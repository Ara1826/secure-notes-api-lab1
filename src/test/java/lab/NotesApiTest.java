package lab;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.io.TempDir;

import java.net.URI;
import java.net.http.*;
import java.nio.file.Path;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class NotesApiTest {
    private static final ObjectMapper JSON = new ObjectMapper();
    private final HttpClient client = HttpClient.newHttpClient();
    private final String password = UUID.randomUUID().toString();
    private HttpServer server;

    @TempDir Path temp;

    @BeforeEach void start() throws Exception {
        var api = new NotesApi(temp.resolve("notes.sqlite").toString(), UUID.randomUUID().toString());
        api.initialize();
        api.createUser("student", password.toCharArray());
        api.createUser("O'Brien", password.toCharArray());
        server = api.start(0);
    }

    @AfterEach void stop() {
        if (server != null) server.stop(0);
    }

    private HttpResponse<String> send(String path, Map<String, String> body, String token) throws Exception {
        var req = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + server.getAddress().getPort() + path));
        if (token != null) req.header("Authorization", "Bearer " + token);
        if (body != null) req.header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(JSON.writeValueAsString(body)));
        return client.send(req.build(), HttpResponse.BodyHandlers.ofString());
    }

    private String login(String username) throws Exception {
        var response = send("/auth/login", Map.of("login", username, "password", password), null);
        assertEquals(200, response.statusCode());
        return JSON.readTree(response.body()).get("access_token").asText();
    }

    @Test void accountCanCreateAndReadOnlyOwnNotes() throws Exception {
        String token = login("O'Brien");
        var save = send("/api/data", Map.of("text", "A < B & C"), token);
        assertEquals(201, save.statusCode());
        assertEquals("A &lt; B &amp; C", JSON.readTree(save.body()).get("text").asText());
        var read = send("/api/data", null, token);
        assertEquals(200, read.statusCode());
        assertEquals(JSON.readTree(save.body()), JSON.readTree(read.body()).get("notes").get(0));
        assertEquals(0, JSON.readTree(send("/api/data", null, login("student")).body()).get("notes").size());
    }

    @Test void rejectsMissingTokenInvalidTokenAndIncorrectPassword() throws Exception {
        assertEquals(401, send("/api/data", null, null).statusCode());
        assertEquals(401, send("/api/data", null, "invalid").statusCode());
        assertEquals(401, send("/auth/login", Map.of("login", "student", "password", "incorrect"), null).statusCode());
    }

    @Test void rejectsBlankNote() throws Exception {
        assertEquals(400, send("/api/data", Map.of("text", " "), login("student")).statusCode());
    }

    @Test void servesNotesPage() throws Exception {
        var page = send("/", null, null);
        assertEquals(200, page.statusCode());
        assertEquals("text/html; charset=UTF-8", page.headers().firstValue("Content-Type").orElseThrow());
        assertTrue(page.body().contains("<title>Личные заметки</title>"));
    }
}
