package com.reviewbot;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;
class JavaScannerTest {
 @Test void detectsIssues(){
  var findings=new JavaScanner().scan("Demo.java","String password = \"abc\";\ntry {} catch(Exception e) {}\nString s=null; s.length();");
  assertEquals(3,findings.size());
 }
 @Test void ignoresComments(){
  assertTrue(new JavaScanner().scan("Demo.java","// String password = \"abc\";\n").isEmpty());
 }
}
