package lab;

import at.favre.lib.crypto.bcrypt.BCrypt;
import com.auth0.jwt.JWT;
import com.auth0.jwt.algorithms.Algorithm;
import com.auth0.jwt.exceptions.JWTVerificationException;
import com.auth0.jwt.interfaces.JWTVerifier;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.sql.*;
import java.time.Instant;
import java.util.*;

public final class NotesApi {
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final String ISSUER = "notes-api";
    private static final String AUDIENCE = "notes-client";
    private static final int TTL = 900;
    private static final int MAX_BODY = 16384;

    private final String database;
    private final Algorithm signing;
    private final JWTVerifier verifier;
    private final String dummyHash;

    NotesApi(String database, String key) {
        this.database = "jdbc:sqlite:" + database;
        signing = Algorithm.HMAC256(key);
        verifier = JWT.require(signing).withIssuer(ISSUER).withAudience(AUDIENCE)
                .withClaimPresence("sub").withClaimPresence("iat").withClaimPresence("exp").build();
        var random = new byte[24];
        RANDOM.nextBytes(random);
        dummyHash = BCrypt.withDefaults().hashToString(12, Base64.getEncoder().encodeToString(random).toCharArray());
    }

    private Connection connect() throws SQLException {
        return DriverManager.getConnection(database);
    }

    void initialize() throws SQLException {
        try (var db = connect(); var sql = db.createStatement()) {
            sql.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, login TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL)");
            sql.execute("CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY, owner INTEGER NOT NULL REFERENCES users(id), body TEXT NOT NULL)");
        }
    }

    void createUser(String login, char[] password) throws SQLException {
        if (login.isBlank() || login.length() > 100 || password.length < 12 ||
                new String(password).getBytes(StandardCharsets.UTF_8).length > 72) {
            throw new IllegalArgumentException("Login: 1–100 characters. Password: 12 characters minimum and 72 UTF-8 bytes maximum.");
        }
        try (var db = connect(); var sql = db.prepareStatement("INSERT INTO users(login,password_hash) VALUES (?,?)")) {
            sql.setString(1, login);
            sql.setString(2, BCrypt.withDefaults().hashToString(12, password));
            sql.executeUpdate();
        } finally {
            Arrays.fill(password, '\0');
        }
    }

    private static String text(JsonNode body, String field) {
        JsonNode value = body == null ? null : body.get(field);
        return value != null && value.isTextual() ? value.textValue() : null;
    }

    private static JsonNode readJson(HttpExchange exchange) throws IOException {
        byte[] bytes = exchange.getRequestBody().readNBytes(MAX_BODY + 1);
        if (bytes.length > MAX_BODY) throw new IllegalArgumentException("Request too large");
        return JSON.readTree(bytes);
    }

    private static void reply(HttpExchange exchange, int code, Object data) throws IOException {
        byte[] body = JSON.writeValueAsBytes(data);
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.getResponseHeaders().set("X-Content-Type-Options", "nosniff");
        exchange.getResponseHeaders().set("Cache-Control", "no-store");
        exchange.sendResponseHeaders(code, body.length);
        exchange.getResponseBody().write(body);
    }

    private static void error(HttpExchange exchange, int code, String message) throws IOException {
        reply(exchange, code, Map.of("error", message));
    }

    private void login(HttpExchange exchange) throws SQLException, IOException {
        JsonNode fields = readJson(exchange);
        String login = text(fields, "login");
        String password = text(fields, "password");
        if (login == null || password == null) {
            error(exchange, 400, "Expected login and password strings");
            return;
        }
        if (login.isEmpty() || login.length() > 100 || password.isEmpty() ||
                password.getBytes(StandardCharsets.UTF_8).length > 72) {
            error(exchange, 401, "Invalid credentials");
            return;
        }
        String id = null;
        String hash = dummyHash;
        try (var db = connect(); var sql = db.prepareStatement("SELECT id,password_hash FROM users WHERE login=?")) {
            sql.setString(1, login);
            try (var row = sql.executeQuery()) {
                if (row.next()) {
                    id = row.getString("id");
                    hash = row.getString("password_hash");
                }
            }
        }
        boolean valid = BCrypt.verifyer().verify(password.toCharArray(), hash).verified;
        if (!valid || id == null) {
            error(exchange, 401, "Invalid credentials");
            return;
        }
        Instant now = Instant.now();
        String token = JWT.create().withSubject(id).withIssuer(ISSUER).withAudience(AUDIENCE)
                .withIssuedAt(now).withExpiresAt(now.plusSeconds(TTL)).sign(signing);
        reply(exchange, 200, Map.of("access_token", token, "token_type", "Bearer", "expires_in", TTL));
    }

    private String owner(HttpExchange exchange) {
        String header = exchange.getRequestHeaders().getFirst("Authorization");
        if (header != null && header.regionMatches(true, 0, "Bearer ", 0, 7)) {
            try {
                return verifier.verify(header.substring(7)).getSubject();
            } catch (JWTVerificationException ignored) {
                return null;
            }
        }
        return null;
    }

    private static String escapeHtml(String text) {
        return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                .replace("\"", "&quot;").replace("'", "&#39;");
    }

    private void notes(HttpExchange exchange, String owner) throws SQLException, IOException {
        if (exchange.getRequestMethod().equals("GET")) {
            var notes = new ArrayList<Map<String, Object>>();
            try (var db = connect(); var sql = db.prepareStatement("SELECT id,body FROM notes WHERE owner=? ORDER BY id")) {
                sql.setString(1, owner);
                try (var rows = sql.executeQuery()) {
                    while (rows.next()) notes.add(Map.of("id", rows.getLong("id"), "text", escapeHtml(rows.getString("body"))));
                }
            }
            reply(exchange, 200, Map.of("notes", notes));
            return;
        }
        String body = text(readJson(exchange), "text");
        if (body == null || body.isBlank() || body.length() > 500) {
            error(exchange, 400, "Expected nonblank text, at most 500 characters");
            return;
        }
        try (var db = connect(); var sql = db.prepareStatement("INSERT INTO notes(owner,body) VALUES (?,?) RETURNING id")) {
            sql.setString(1, owner);
            sql.setString(2, body);
            try (var result = sql.executeQuery()) {
                if (!result.next()) throw new SQLException("Note ID missing");
                reply(exchange, 201, Map.of("id", result.getLong(1), "text", escapeHtml(body)));
            }
        }
    }

    private void handle(HttpExchange exchange) throws IOException {
        try (exchange) {
            try {
                String method = exchange.getRequestMethod();
                switch (exchange.getRequestURI().getPath()) {
                    case "/" -> {
                        if ("GET".equals(method)) showPage(exchange);
                        else methodNotAllowed(exchange, "GET");
                    }
                    case "/auth/login" -> {
                        if ("POST".equals(method)) login(exchange);
                        else methodNotAllowed(exchange, "POST");
                    }
                    case "/api/data" -> {
                        String user = owner(exchange);
                        if (user == null) {
                            exchange.getResponseHeaders().set("WWW-Authenticate", "Bearer");
                            error(exchange, 401, "Valid bearer token required");
                        } else if ("GET".equals(method) || "POST".equals(method)) {
                            notes(exchange, user);
                        } else methodNotAllowed(exchange, "GET, POST");
                    }
                    default -> error(exchange, 404, "Not found");
                }
            } catch (JsonProcessingException | IllegalArgumentException invalid) {
                error(exchange, 400, "Invalid request body");
            } catch (SQLException failure) {
                error(exchange, 500, "Database operation failed");
            }
        }
    }

    private static void methodNotAllowed(HttpExchange exchange, String allowed) throws IOException {
        exchange.getResponseHeaders().set("Allow", allowed);
        error(exchange, 405, "Method not allowed");
    }

    private static void showPage(HttpExchange exchange) throws IOException {
        try (var page = NotesApi.class.getResourceAsStream("/index.html")) {
            if (page == null) {
                error(exchange, 500, "Page resource missing");
                return;
            }
            byte[] body = page.readAllBytes();
            exchange.getResponseHeaders().set("Content-Type", "text/html; charset=UTF-8");
            exchange.getResponseHeaders().set("X-Content-Type-Options", "nosniff");
            exchange.getResponseHeaders().set("Cache-Control", "no-store");
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
        }
    }

    public static void main(String[] args) throws Exception {
        String key = System.getenv("JWT_SECRET");
        if (key == null || key.getBytes(StandardCharsets.UTF_8).length < 32)
            throw new IllegalArgumentException("Set JWT_SECRET to at least 32 random bytes.");
        var api = new NotesApi(System.getenv().getOrDefault("NOTES_DB", "notes.sqlite"), key);
        api.initialize();
        if (args.length == 2 && "create-user".equals(args[0])) {
            var console = System.console();
            if (console == null) throw new IllegalStateException("Use an interactive terminal to create a user.");
            api.createUser(args[1], console.readPassword("Password: "));
            System.out.println("Account created.");
            return;
        }
        int port = Integer.parseInt(System.getenv().getOrDefault("PORT", "5000"));
        var server = api.start(port);
        System.out.println("Listening on http://127.0.0.1:" + server.getAddress().getPort());
    }

    HttpServer start(int port) throws IOException {
        var server = HttpServer.create(new InetSocketAddress("127.0.0.1", port), 0);
        server.createContext("/", this::handle);
        server.start();
        return server;
    }
}
