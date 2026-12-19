package com.reviewbot;
import org.springframework.web.bind.annotation.*;
import org.springframework.http.*;
import org.springframework.jdbc.core.JdbcTemplate;
import com.fasterxml.jackson.databind.*;
import jakarta.servlet.http.*;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.security.*;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.*;

@RestController
public class ApiController {
 private final GitHubClient gh; private final ReviewService reviews; private final JdbcTemplate db; private final ObjectMapper json;
 private final SecureRandom random=new SecureRandom();
 public ApiController(GitHubClient gh,ReviewService reviews,JdbcTemplate db,ObjectMapper json){this.gh=gh;this.reviews=reviews;this.db=db;this.json=json;}
 String env(String k){return GitHubClient.env(k);}
 String front(){return env("FRONTEND_URL");}
 String back(){return env("BACKEND_URL");}
 String random(){byte[] b=new byte[32];random.nextBytes(b);return GitHubClient.b64(b);}
 String hash(String s){try{return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8)));}catch(Exception e){throw new IllegalStateException(e);}}
 String cookie(HttpServletRequest r,String name){if(r.getCookies()!=null)for(Cookie c:r.getCookies())if(c.getName().equals(name))return c.getValue();return "";}
 void setCookie(HttpServletResponse r,String name,String value,int age){boolean secure=back().startsWith("https://");r.addHeader("Set-Cookie",ResponseCookie.from(name,value).httpOnly(true).secure(secure).sameSite(secure?"None":"Lax").path("/").maxAge(age).build().toString());}
 Map<String,Object> session(HttpServletRequest r){var rows=db.queryForList("SELECT token,login FROM rb_sessions WHERE id=? AND expires>?",hash(cookie(r,"rb_session")),Instant.now().getEpochSecond());if(rows.isEmpty())throw new org.springframework.web.server.ResponseStatusException(HttpStatus.UNAUTHORIZED,"Sign in required");return rows.get(0);}
 void origin(HttpServletRequest r){if(!front().equals(r.getHeader("Origin")))throw new org.springframework.web.server.ResponseStatusException(HttpStatus.FORBIDDEN);}
 @GetMapping("/health") public Map<String,String> health(){return Map.of("status","ok");}
 @GetMapping("/login") public void login(HttpServletResponse res) throws Exception{
  String state=random();setCookie(res,"rb_state",state,600);
  res.sendRedirect("https://github.com/login/oauth/authorize?client_id="+java.net.URLEncoder.encode(env("GITHUB_CLIENT_ID"),StandardCharsets.UTF_8)+"&redirect_uri="+java.net.URLEncoder.encode(back()+"/callback",StandardCharsets.UTF_8)+"&state="+state);
 }
 @GetMapping("/callback") public void callback(@RequestParam String code,@RequestParam String state,HttpServletRequest req,HttpServletResponse res)throws Exception{
  String saved=cookie(req,"rb_state");if(saved.isEmpty()||!MessageDigest.isEqual(saved.getBytes(StandardCharsets.UTF_8),state.getBytes(StandardCharsets.UTF_8)))throw new org.springframework.web.server.ResponseStatusException(HttpStatus.BAD_REQUEST,"Invalid OAuth state");
  String token=gh.exchange(code), login=gh.get("/user",token).path("login").asText(), sid=random();
  db.update("DELETE FROM rb_sessions WHERE expires<?",Instant.now().getEpochSecond());
  db.update("INSERT INTO rb_sessions(id,token,login,expires) VALUES (?,?,?,?)",hash(sid),token,login,Instant.now().getEpochSecond()+86400);
  setCookie(res,"rb_state","",0);setCookie(res,"rb_session",sid,86400);res.sendRedirect(front());
 }
 @GetMapping("/me") public Map<String,Object> me(HttpServletRequest req){
  try{var s=session(req);return Map.of("authenticated",true,"login",s.get("login"),"install_url","https://github.com/apps/"+env("GITHUB_APP_SLUG")+"/installations/new");}
  catch(org.springframework.web.server.ResponseStatusException e){return Map.of("authenticated",false);}
 }
 @PostMapping("/logout") public Map<String,Boolean> logout(HttpServletRequest req,HttpServletResponse res){origin(req);db.update("DELETE FROM rb_sessions WHERE id=?",hash(cookie(req,"rb_session")));setCookie(res,"rb_session","",0);return Map.of("ok",true);}
 @GetMapping("/repos") public Object repos(HttpServletRequest req){return reviews.repos((String)session(req).get("token"));}
 @PostMapping("/scan/{id}") public Object scan(@PathVariable long id,HttpServletRequest req){
  origin(req);var list=reviews.repos((String)session(req).get("token"));
  var repo=list.stream().filter(x->((Number)x.get("id")).longValue()==id).findFirst().orElseThrow(()->new org.springframework.web.server.ResponseStatusException(HttpStatus.FORBIDDEN));
  long inst=((Number)repo.get("installation_id")).longValue();String name=(String)repo.get("full_name");
  String token=gh.installationToken(inst);
  String branch=java.net.URLEncoder.encode((String)repo.get("default_branch"),StandardCharsets.UTF_8).replace("+","%20");
  String sha=gh.get("/repos/"+name+"/commits/"+branch,token).path("sha").asText();
  reviews.review(id,name,inst,sha);return Map.of("ok",true);
 }
 @GetMapping("/reports") public Object reports(HttpServletRequest req){
  var repos=reviews.repos((String)session(req).get("token"));List<Object> out=new ArrayList<>();
  for(var repo:repos){long id=((Number)repo.get("id")).longValue();
   for(var row:db.queryForList("SELECT id,repo,sha,findings,created_at FROM rb_reports WHERE repo_id=? ORDER BY created_at DESC LIMIT 100",id)){
    try{row.put("findings",json.readTree((String)row.get("findings")));row.put("created_at",row.get("created_at").toString());out.add(row);}catch(Exception e){throw new IllegalStateException(e);}
   }
  }return out;
 }
 @PostMapping("/webhook") public Object webhook(@RequestBody byte[] raw,@RequestHeader(value="X-Hub-Signature-256",defaultValue="") String sig,@RequestHeader(value="X-GitHub-Event",defaultValue="") String event,@RequestHeader(value="X-GitHub-Delivery",defaultValue="") String delivery)throws Exception{
  if(raw.length>2000000||delivery.isBlank())throw new org.springframework.web.server.ResponseStatusException(HttpStatus.BAD_REQUEST);
  Mac mac=Mac.getInstance("HmacSHA256");mac.init(new SecretKeySpec(env("GITHUB_WEBHOOK_SECRET").getBytes(StandardCharsets.UTF_8),"HmacSHA256"));
  String expected="sha256="+HexFormat.of().formatHex(mac.doFinal(raw));
  if(!MessageDigest.isEqual(expected.getBytes(StandardCharsets.UTF_8),sig.getBytes(StandardCharsets.UTF_8)))throw new org.springframework.web.server.ResponseStatusException(HttpStatus.FORBIDDEN);
  JsonNode p=json.readTree(raw);
  if(!event.equals("push")&&!event.equals("pull_request"))return Map.of("ignored",true);
  if(event.equals("pull_request")&&!Set.of("opened","synchronize","reopened").contains(p.path("action").asText()))return Map.of("ignored",true);
  if(event.equals("push")&&p.path("deleted").asBoolean())return Map.of("ignored",true);
  String sha=event.equals("push")?p.path("after").asText():p.path("pull_request").path("head").path("sha").asText();
  if(sha.isBlank()||sha.matches("0+"))return Map.of("ignored",true);
  // Synchronous processing: record delivery only after success so GitHub can redeliver failures.
  if(!db.queryForList("SELECT id FROM rb_deliveries WHERE id=?",delivery).isEmpty())return Map.of("duplicate",true);
  long id=p.path("repository").path("id").asLong(), inst=p.path("installation").path("id").asLong();
  String name=p.path("repository").path("full_name").asText();
  var findings=reviews.review(id,name,inst,sha);
  if(event.equals("pull_request")){
   StringBuilder body=new StringBuilder("### ReviewBot Java review\nCommit: "+sha.substring(0,12)+"\nPotential findings: "+findings.size()+"\n");
   for(var f:findings.stream().limit(30).toList())body.append("\n- ").append(f.severity()).append(": ").append(f.issue()).append(" at ").append(f.file()).append(":").append(f.line()).append(" — ").append(f.fix());
   gh.post("/repos/"+name+"/issues/"+p.path("number").asLong()+"/comments",gh.installationToken(inst),Map.of("body",body.toString()));
  }
  db.update("INSERT INTO rb_deliveries(id) VALUES (?) ON CONFLICT DO NOTHING",delivery);
  return Map.of("accepted",true);
 }
}
