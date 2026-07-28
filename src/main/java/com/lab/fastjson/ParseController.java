package com.lab.fastjson;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.parser.ParserConfig;
import org.springframework.web.bind.annotation.*;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Vulnerable JSON parsing endpoints.
 *
 * Each endpoint feeds user-controlled JSON directly into Fastjson's parser
 * (JSON.parse / JSON.parseObject) with NO SafeMode - replicating a real-world
 * vulnerable application that an attacker could target with the
 * @JSONType-based gadget-free RCE payload.
 */
@RestController
public class ParseController {

    /**
     * Landing page - displays lab info and vulnerability details.
     */
    @GetMapping(value = "/", produces = "text/html; charset=UTF-8")
    public String index() {
        ParserConfig config = ParserConfig.getGlobalInstance();
        return "<!DOCTYPE html><html><head><meta charset='UTF-8'>"
                + "<title>Fastjson 1.2.83 RCE Lab - CVE-2026-16723</title>"
                + "<style>"
                + "body{font-family:monospace;max-width:900px;margin:40px auto;padding:0 20px;background:#1a1a2e;color:#e0e0e0}"
                + "h1{color:#e94560}h2{color:#0f3460;border-bottom:1px solid #333;padding-bottom:5px}"
                + "code{background:#16213e;padding:2px 6px;border-radius:3px;color:#e94560}"
                + ".warn{background:#e94560;color:#fff;padding:15px;border-radius:5px;font-weight:bold}"
                + "table{border-collapse:collapse;width:100%}td,th{border:1px solid #333;padding:8px;text-align:left}"
                + "th{background:#16213e}a{color:#0f3460}"
                + "</style></head><body>"
                + "<div class='warn'>VULNERABLE LAB ENVIRONMENT - FOR SECURITY RESEARCH ONLY. DO NOT EXPOSE TO UNTRUSTED NETWORKS.</div>"
                + "<h1>Fastjson 1.2.83 RCE Lab</h1>"
                + "<h2>CVE-2026-16723</h2>"
                + "<table>"
                + "<tr><th>Item</th><th>Value</th></tr>"
                + "<tr><td>Fastjson Version</td><td><code>1.2.83</code> (last 1.x release, affected: 1.2.68-1.2.83)</td></tr>"
                + "<tr><td>SafeMode</td><td><code>" + config.isSafeMode() + "</code> (disabled = VULNERABLE)</td></tr>"
                + "<tr><td>AutoType Support</td><td><code>" + config.isAutoTypeSupport() + "</code> (not required for this CVE)</td></tr>"
                + "<tr><td>Packaging</td><td>Spring Boot fat-JAR (LaunchedURLClassLoader) - exploit prerequisite met</td></tr>"
                + "<tr><td>Java Version</td><td><code>" + System.getProperty("java.version") + "</code></td></tr>"
                + "<tr><td>CVE</td><td>CVE-2026-16723 (CVSS 9.0)</td></tr>"
                + "</table>"
                + "<h2>Endpoints</h2>"
                + "<table>"
                + "<tr><th>Method</th><th>Path</th><th>Description</th></tr>"
                + "<tr><td>GET</td><td><code>/</code></td><td>This page</td></tr>"
                + "<tr><td>POST</td><td><code>/parse</code></td><td>JSON.parse(body) - primary trigger</td></tr>"
                + "<tr><td>POST</td><td><code>/parseObject</code></td><td>JSON.parseObject(body)</td></tr>"
                + "<tr><td>GET</td><td><code>/status</code></td><td>Fastjson config status (JSON)</td></tr>"
                + "</table>"
                + "<h2>Vulnerability Summary</h2>"
                + "<p>Fastjson's <code>checkAutoType()</code> converts the <code>@type</code> value into a resource "
                + "path and probes it via <code>getResourceAsStream()</code>. A crafted payload triggers "
                + "<code>LaunchedURLClassLoader</code> to fetch a remote JAR over HTTP. ASM detects the "
                + "<code>@JSONType</code> annotation on the fetched class and treats it as a trust signal, "
                + "bypassing the dangerous-base-class check. The class is then loaded via "
                + "<code>defineClass()</code>, executing its static initializer block - achieving RCE "
                + "<b>without any classpath gadget and without AutoType enabled</b>.</p>"
                + "<h2>Remediation</h2>"
                + "<ul>"
                + "<li>Enable SafeMode: <code>-Dfastjson.parser.safeMode=true</code></li>"
                + "<li>Or migrate to <code>com.alibaba.fastjson2:fastjson2</code> (unaffected)</li>"
                + "</ul>"
                + "<p style='color:#666;margin-top:30px;font-size:12px'>Reference: Kirill Firsov (@k_firsov) disclosure, Jul 19 2026</p>"
                + "</body></html>";
    }

    /**
     * POST /parse - feeds raw body into JSON.parse().
     * This is the primary RCE trigger endpoint.
     */
    /**
     * POST /parse - feeds raw body into JSON.parse().
     * CRITICAL: Sets TCCL to LaunchedURLClassLoader so Fastjson's
     * checkAutoType resource probing can load classes from remote JARs.
     */
    @PostMapping("/parse")
    public Map<String, Object> parse(@RequestBody String body) {
        Map<String, Object> result = new LinkedHashMap<>();
        ClassLoader original = Thread.currentThread().getContextClassLoader();
        try {
            // Key: LaunchedURLClassLoader is needed for remote jar class loading
            Thread.currentThread().setContextClassLoader(ParserConfig.class.getClassLoader());
            Object obj = JSON.parse(body);
            result.put("ok", true);
            result.put("result", String.valueOf(obj));
            result.put("class", obj == null ? "null" : obj.getClass().getName());
        } catch (Throwable e) {
            result.put("ok", false);
            result.put("error", e.getClass().getName() + ": " + e.getMessage());
        } finally {
            Thread.currentThread().setContextClassLoader(original);
        }
        return result;
    }

    /**
     * POST /parseObject - feeds raw body into JSON.parseObject().
     * Same TCCL swap as /parse for LaunchedURLClassLoader-based RCE.
     */
    @PostMapping("/parseObject")
    public Map<String, Object> parseObject(@RequestBody String body) {
        Map<String, Object> result = new LinkedHashMap<>();
        ClassLoader original = Thread.currentThread().getContextClassLoader();
        try {
            Thread.currentThread().setContextClassLoader(ParserConfig.class.getClassLoader());
            Object obj = JSON.parseObject(body);
            result.put("ok", true);
            result.put("result", String.valueOf(obj));
            result.put("class", obj == null ? "null" : obj.getClass().getName());
        } catch (Throwable e) {
            result.put("ok", false);
            result.put("error", e.getClass().getName() + ": " + e.getMessage());
        } finally {
            Thread.currentThread().setContextClassLoader(original);
        }
        return result;
    }

    /**
     * GET /status - returns current Fastjson parser configuration.
     */
    @GetMapping("/status")
    public Map<String, Object> status() {
        ParserConfig config = ParserConfig.getGlobalInstance();
        Map<String, Object> status = new LinkedHashMap<>();
        status.put("fastjsonVersion", "1.2.83");
        status.put("safeMode", config.isSafeMode());
        status.put("autoTypeSupport", config.isAutoTypeSupport());
        status.put("javaVersion", System.getProperty("java.version"));
        status.put("javaVm", System.getProperty("java.vm.name"));
        status.put("vulnerable", !config.isSafeMode());
        status.put("note", "SafeMode=false means this instance is VULNERABLE to CVE-2026-16723");
        return status;
    }
}
