package com.reviewbot;
import com.fasterxml.jackson.databind.*;
import org.springframework.stereotype.Service;
import org.springframework.jdbc.core.JdbcTemplate;
import java.util.*;
import java.nio.charset.StandardCharsets;

@Service
public class ReviewService {
 private final GitHubClient gh; private final JavaScanner scanner; private final JdbcTemplate db; private final ObjectMapper json;
 public ReviewService(GitHubClient gh,JavaScanner scanner,JdbcTemplate db,ObjectMapper json){this.gh=gh;this.scanner=scanner;this.db=db;this.json=json;}
 public List<Map<String,Object>> repos(String token){
  List<Map<String,Object>> out=new ArrayList<>();
  for(int page=1;page<=100;page++){
   JsonNode a=gh.get("/user/installations?per_page=100&page="+page,token).path("installations");
   for(JsonNode inst:a){long id=inst.path("id").asLong();
    for(int p=1;p<=100;p++){
     JsonNode rs=gh.get("/user/installations/"+id+"/repositories?per_page=100&page="+p,token).path("repositories");
     for(JsonNode r:rs) out.add(Map.of("id",r.path("id").asLong(),"full_name",r.path("full_name").asText(),"installation_id",id,"default_branch",r.path("default_branch").asText()));
     if(rs.size()<100)break;
    }
   } if(a.size()<100)break;
  } return out;
 }
 public List<JavaScanner.Finding> review(long id,String name,long installation,String sha){
  if(!name.matches("[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")||!sha.matches("[a-fA-F0-9]{40}"))throw new IllegalArgumentException("Invalid repository or SHA");
  String token=gh.installationToken(installation);
  JsonNode tree=gh.get("/repos/"+name+"/git/trees/"+sha+"?recursive=1",token);
  if(tree.path("truncated").asBoolean())throw new IllegalStateException("Incomplete repository tree");
  List<JavaScanner.Finding> findings=new ArrayList<>();int count=0;
  for(JsonNode item:tree.path("tree")){
   String path=item.path("path").asText();
   if(!item.path("type").asText().equals("blob")||!path.endsWith(".java")||path.matches(".*(^|/)(target|build|node_modules)/.*"))continue;
   if(++count>200||item.path("size").asLong()>500000)throw new IllegalStateException("Repository exceeds scan limits");
   String blob=item.path("sha").asText();
   JsonNode data=gh.get("/repos/"+name+"/git/blobs/"+blob,token);
   String source=new String(Base64.getMimeDecoder().decode(data.path("content").asText()),StandardCharsets.UTF_8);
   findings.addAll(scanner.scan(path,source));
  }
  try{db.update("INSERT INTO rb_reports(repo_id,repo,sha,findings) VALUES (?,?,?,?) ON CONFLICT(repo_id,sha) DO NOTHING",id,name,sha,json.writeValueAsString(findings));}
  catch(Exception e){throw new IllegalStateException(e);}
  return findings;
 }
}
