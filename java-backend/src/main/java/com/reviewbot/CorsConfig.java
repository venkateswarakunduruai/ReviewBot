package com.reviewbot;
import org.springframework.context.annotation.*;
import org.springframework.web.servlet.config.annotation.*;
@Configuration
public class CorsConfig implements WebMvcConfigurer {
 public void addCorsMappings(CorsRegistry r){r.addMapping("/**").allowedOrigins(System.getenv().getOrDefault("FRONTEND_URL","http://localhost:5173")).allowedMethods("GET","POST","OPTIONS").allowCredentials(true);}
}
