package com.example.vuln;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.Statement;

/**
 * Intentionally-vulnerable controller fixture for scanner smoke testing.
 * DO NOT use in production — each pattern below is a deliberate flaw.
 */
public class UserController {

    // ⚠ Trufflehog target: hard-coded AWS access key (test value from
    // AWS docs, not real, but matches the AWS key detector regex).
    private static final String AWS_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE";
    private static final String AWS_SECRET_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";

    // ⚠ Semgrep target: SQL injection via string concatenation.
    // Pattern: java.lang.security.audit.sqli.jdbc-sqli
    public ResultSet findUserByName(String username) throws Exception {
        Connection conn = DriverManager.getConnection(
            "jdbc:mysql://localhost/db", "user", "pass");
        Statement stmt = conn.createStatement();
        String sql = "SELECT * FROM users WHERE name = '" + username + "'";
        return stmt.executeQuery(sql);
    }

    // ⚠ Semgrep target: command injection via Runtime.exec on user input.
    public void runReport(String reportName) throws Exception {
        Runtime.getRuntime().exec("/bin/sh -c report " + reportName);
    }
}
