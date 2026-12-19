package com.reviewbot;
import java.util.*;
import java.util.regex.*;
import org.springframework.stereotype.Service;

@Service
public class JavaScanner {
 public record Finding(String language,String file,int line,String issue,String severity,String reason,String fix) {}
 private static final Pattern TOKENS=Pattern.compile("//[^\\n]*|/\\*[\\s\\S]*?\\*/|\"(?:\\\\.|[^\"\\\\])*\"|'(?:\\\\.|[^'\\\\])*'");
 private static final Pattern EMPTY=Pattern.compile("\\bcatch\\s*\\([^)]*\\)\\s*\\{\\s*\\}");
 private static final Pattern SECRET=Pattern.compile("\\b(?:password|passwd|apiKey|secret)\\s*=\\s*\"[^\"\\n]+\"",Pattern.CASE_INSENSITIVE);
 private static final Pattern SQL=Pattern.compile("\\b(?:executeQuery|executeUpdate|execute)\\s*\\([^;\\n]*\\+");
 private static final Pattern NULL=Pattern.compile("\\b(?:String|Object|[A-Z]\\w*)\\s+(\\w+)\\s*=\\s*null\\s*;");
 public List<Finding> scan(String file,String source) {
  List<Finding> out=new ArrayList<>();
  StringBuilder masked=new StringBuilder(source);
  Matcher tokens=TOKENS.matcher(source);
  while(tokens.find()) for(int i=tokens.start();i<tokens.end();i++) if(masked.charAt(i)!='\n') masked.setCharAt(i,' ');
  String code=masked.toString();
  Matcher m=EMPTY.matcher(code);
  while(m.find()) add(out,file,source,m.start(),"Empty catch block","Medium","Exception is ignored.","Handle or safely log the exception.");
  m=SECRET.matcher(source);
  while(m.find()) if(code.charAt(m.start())!=' ') add(out,file,source,m.start(),"Possible hardcoded secret","High","Credential-like variable contains a literal.","Use a secret manager and rotate exposed credentials.");
  m=SQL.matcher(source);
  while(m.find()) if(code.charAt(m.start())!=' ') add(out,file,source,m.start(),"Possible SQL injection","High","Database call concatenates values.","Use parameterized queries.");
  m=NULL.matcher(code);
  while(m.find()){
   String tail=code.substring(m.end());
   Matcher use=Pattern.compile("\\b"+Pattern.quote(m.group(1))+"\\s*\\.").matcher(tail);
   if(use.find() && !Pattern.compile("[{}]|\\b(?:if|return|throw|while|for)\\b|\\b"+Pattern.quote(m.group(1))+"\\s*=(?!=)").matcher(tail.substring(0,use.start())).find())
    add(out,file,source,m.end()+use.start(),"Potential NullPointerException","High","Null variable is dereferenced.","Initialize the value or check for null.");
  }
  return out;
 }
 private void add(List<Finding> out,String file,String source,int pos,String issue,String severity,String reason,String fix){
  int line=1; for(int i=0;i<pos;i++) if(source.charAt(i)=='\n') line++;
  out.add(new Finding("Java",file,line,issue,severity,reason,fix));
 }
}
