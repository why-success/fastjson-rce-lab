package com.lab.fastjson;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * Fastjson 1.2.83 RCE (CVE-2026-16723) Vulnerable Lab Environment.
 *
 * This is a deliberately vulnerable application for security research and
 * education purposes ONLY. It bundles Fastjson 1.2.83 (SafeMode disabled by
 * default) inside a Spring Boot fat-JAR - the exact preconditions required
 * to demonstrate CVE-2026-16723.
 *
 * WARNING: Do NOT deploy this in production or expose it to untrusted networks.
 */
@SpringBootApplication
public class Application {
    public static void main(String[] args) {
        SpringApplication.run(Application.class, args);
    }
}
