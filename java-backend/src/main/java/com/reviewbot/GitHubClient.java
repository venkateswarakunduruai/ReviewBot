package com.reviewbot;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestClient;
import org.springframework.http.*;
import com.fasterxml.jackson.databind.*;
import java.security.*;
import java.security.spec.*;
import java.time.Instant;
import java.util.*;
import java.nio.charset.StandardCharsets;

@Service
public class GitHubClient {
 private final RestClient http=RestClient.builder().baseUrl("https://api.github.com").defaultHeader("Accept","application/vnd.github+json").build();
 static String env(String key){String v=System.getenv(key); if(v==null||v.isBlank()) throw new IllegalStateException("Missing "+key); return v;}
 JsonNode get(String path,String token){return http.get().uri(path).header("Authorization","Bearer "+token).retrieve().body(JsonNode.class);}
 JsonNode post(String path,String token,Object body){return http.post().uri(path).header("Authorization","Bearer "+token).body(body).retrieve().body(JsonNode.class);}
 String exchange(String code){
  JsonNode n=RestClient.create().post().uri("https://github.com/login/oauth/access_token").header("Accept","application/json").body(Map.of("client_id",env("GITHUB_CLIENT_ID"),"client_secret",env("GITHUB_CLIENT_SECRET"),"code",code,"redirect_uri",env("BACKEND_URL")+"/callback")).retrieve().body(JsonNode.class);
  if(n==null||!n.hasNonNull("access_token")) throw new IllegalStateException("OAuth exchange failed");
  return n.get("access_token").asText();
 }
 static String b64(byte[] b){return Base64.getUrlEncoder().withoutPadding().encodeToString(b);}
 static byte[] wrapPkcs1(byte[] key){
  byte[] prefix=HexFormat.of().parseHex("020100300d06092a864886f70d0101010500");
  byte[] oct=derTag(4,key);byte[] body=new byte[prefix.length+oct.length];
  System.arraycopy(prefix,0,body,0,prefix.length);System.arraycopy(oct,0,body,prefix.length,oct.length);
  return derTag(48,body);
 }
 static byte[] derTag(int tag,byte[] data){
  java.io.ByteArrayOutputStream out=new java.io.ByteArrayOutputStream();out.write(tag);
  int n=data.length;if(n<128)out.write(n);else{int bytes=(32-Integer.numberOfLeadingZeros(n)+7)/8;out.write(128|bytes);for(int i=bytes-1;i>=0;i--)out.write(n >>> (8*i));}
  out.writeBytes(data);return out.toByteArray();
 }
 String installationToken(long id){
  try{
   String pem=env("GITHUB_PRIVATE_KEY").replace("\\n","\n");
   boolean pkcs1=pem.contains("-----BEGIN RSA PRIVATE KEY-----");
   pem=pem.replace("-----BEGIN PRIVATE KEY-----","").replace("-----END PRIVATE KEY-----","")
     .replace("-----BEGIN RSA PRIVATE KEY-----","").replace("-----END RSA PRIVATE KEY-----","")
     .replaceAll("\\s","");
   byte[] der=Base64.getDecoder().decode(pem);
   // A PEM may have been stored without its header. Inspect the DER structure.
   if (!pkcs1) {
    int pos=1;
    if (der.length<4 || der[0]!=0x30) throw new IllegalArgumentException("Invalid RSA key");
    int len=der[pos++] & 255;
    if ((len & 128)!=0) pos+=len & 127;
    if (pos+3>=der.length || der[pos++]!=0x02) throw new IllegalArgumentException("Invalid RSA key version");
    int versionLength=der[pos++] & 255;
    pos+=versionLength;
    if (pos>=der.length) throw new IllegalArgumentException("Invalid RSA key");
    pkcs1=der[pos]==0x02;
   }
   if(pkcs1) der=wrapPkcs1(der);
   PrivateKey key=KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(der));
   long now=Instant.now().getEpochSecond();
   String h=b64("{\"alg\":\"RS256\",\"typ\":\"JWT\"}".getBytes(StandardCharsets.UTF_8));
   String p=b64(("{\"iat\":"+(now-60)+",\"exp\":"+(now+540)+",\"iss\":\""+env("GITHUB_APP_ID")+"\"}").getBytes(StandardCharsets.UTF_8));
   Signature s=Signature.getInstance("SHA256withRSA");s.initSign(key);s.update((h+"."+p).getBytes(StandardCharsets.UTF_8));
   return post("/app/installations/"+id+"/access_tokens",h+"."+p+"."+b64(s.sign()),Map.of()).get("token").asText();
  }catch(Exception e){throw new IllegalStateException("Cannot create installation token",e);}
 }
}
