package com.reviewbot;
import org.springframework.context.annotation.*;
import org.springframework.boot.autoconfigure.jdbc.DataSourceProperties;
import javax.sql.DataSource;
import java.net.*;
import java.nio.charset.StandardCharsets;
@Configuration
public class DatabaseConfig {
 @Bean public DataSource dataSource(DataSourceProperties props){
  String url=System.getenv("DATABASE_URL");
  if(url==null||url.isBlank())return props.initializeDataSourceBuilder().build();
  if(url.startsWith("jdbc:"))return props.initializeDataSourceBuilder().url(url).build();
  URI u=URI.create(url);
  if(!"postgresql".equals(u.getScheme())&&!"postgres".equals(u.getScheme()))throw new IllegalArgumentException("Expected PostgreSQL URL");
  String[] auth=u.getRawUserInfo().split(":",2);
  String jdbc="jdbc:postgresql://"+u.getHost()+":"+(u.getPort()<0?5432:u.getPort())+u.getRawPath()+(u.getRawQuery()==null?"":"?"+u.getRawQuery());
  return props.initializeDataSourceBuilder().url(jdbc).username(URLDecoder.decode(auth[0],StandardCharsets.UTF_8)).password(URLDecoder.decode(auth.length>1?auth[1]:"",StandardCharsets.UTF_8)).build();
 }
}
