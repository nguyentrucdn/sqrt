import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Deque;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.Executors;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import javax.crypto.Mac;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

/** The sample shop for the live tests. Each route has one planted flaw when VULNERABLE=1. */
public class Live {
    static final boolean BAD = "1".equals(System.getenv("VULNERABLE"));
    static final Path FILES = Path.of(String.valueOf(System.getenv("FILES")));
    static final String PRIVATE = "Ann Example, 1 Sample Street, member since 2019, 14 orders, next delivery on Tuesday";
    static final Map<String, String> PASSWORDS = Map.of("ann", "ann-password", "ben", "ben-password");
    static final List<Map<String, String>> PRODUCTS = List.of(
        Map.of("name", "tea", "price", "4", "hidden", "0"), Map.of("name", "secret tea", "price", "9", "hidden", "1"));

    static final Map<String, String> settings = new TreeMap<>(Map.of("name", "Ann", "role", "user"));
    static final Map<String, Integer> failed = new TreeMap<>();
    static boolean cart = false;
    static String paid = "no", hook = "none";

    /**
     * Java has no database in its standard library, so this small stand-in reads the WHERE
     * part of a query: text, numbers, columns, =, AND, OR and brackets. Like a real
     * database, it knows nothing about where the query came from.
     */
    static class Where {
        static final Pattern WORD = Pattern.compile("\\s*('(?:[^']|'')*'|\\w+|[=()?])");
        final Deque<String> words = new ArrayDeque<>();
        final Deque<String> args;
        final Map<String, String> row;

        Where(String text, Map<String, String> row, String... args) {
            this.row = row;
            this.args = new ArrayDeque<>(Arrays.asList(args));
            Matcher m = WORD.matcher(text.strip());
            int end = 0;
            while (m.lookingAt()) {
                words.add(m.group(1));
                end = m.end();
                m.region(end, m.regionEnd());
            }
            if (end != text.strip().length()) throw new IllegalStateException("syntax error");
        }

        static List<Map<String, String>> find(String where, String... args) {
            List<Map<String, String>> found = new ArrayList<>();
            for (Map<String, String> row : PRODUCTS) {
                Where w = new Where(where, row, args);
                boolean ok = w.any();
                if (!w.words.isEmpty()) throw new IllegalStateException("syntax error");
                if (ok) found.add(row);
            }
            return found;
        }

        boolean at(String word) {
            boolean here = word.equalsIgnoreCase(words.peek());
            if (here) words.poll();
            return here;
        }

        boolean any() {
            boolean ok = all();
            while (at("OR")) ok |= all();
            return ok;
        }

        boolean all() {
            boolean ok = compare();
            while (at("AND")) ok &= compare();
            return ok;
        }

        boolean compare() {
            boolean ok;
            if (at("(")) {
                ok = any();
                if (!at(")")) throw new IllegalStateException("syntax error");
                return ok;
            }
            String left = value();
            if (!at("=")) throw new IllegalStateException("syntax error");
            return left.equals(value());
        }

        String value() {
            String w = words.isEmpty() ? "" : words.poll();
            if (w.equals("?")) return args.poll();
            if (w.startsWith("'")) return w.substring(1, w.length() - 1).replace("''", "'");
            if (row.containsKey(w)) return row.get(w);
            if (w.matches("\\d+")) return w;
            throw new IllegalStateException("syntax error");
        }
    }

    static byte[] sign(String key, byte[] text) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key.getBytes(), "HmacSHA256"));
        return mac.doFinal(text);
    }

    static String b64(byte[] raw) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
    }

    static String newToken(String user) throws Exception {
        String text = b64("{\"alg\":\"HS256\",\"typ\":\"JWT\"}".getBytes()) + "." + b64(("{\"user\":\"" + user + "\"}").getBytes());
        return text + "." + b64(sign("sample-secret", text.getBytes()));
    }

    /** One request. Java has no JSON reader, so bodies are read as flat objects of text. */
    record Call(HttpExchange x, String path, Map<String, String> query, byte[] body) {
        static Call of(HttpExchange x) throws IOException {
            Map<String, String> query = new HashMap<>();
            String raw = x.getRequestURI().getRawQuery();
            for (String pair : raw == null ? new String[0] : raw.split("&")) {
                String[] p = pair.split("=", 2);
                query.put(p[0], p.length < 2 ? "" : URLDecoder.decode(p[1], StandardCharsets.UTF_8));
            }
            return new Call(x, x.getRequestURI().getPath(), query, x.getRequestBody().readAllBytes());
        }

        String in(String name) {
            return query.getOrDefault(name, "");
        }

        String header(String name) {
            String v = x.getRequestHeaders().getFirst(name);
            return v == null ? "" : v;
        }

        Map<String, String> fields() {
            Map<String, String> out = new HashMap<>();
            Matcher m = Pattern.compile("\"(\\w+)\"\\s*:\\s*\"([^\"]*)\"").matcher(new String(body, StandardCharsets.UTF_8));
            while (m.find()) out.put(m.group(1), m.group(2));
            return out;
        }

        /** With trusting, a signature is checked only if the token has one. */
        String user(boolean trusting) throws Exception {
            String token = header("Authorization").replace("Bearer ", "");
            Matcher cookie = Pattern.compile("session=([^;]*)").matcher(header("Cookie"));
            if (token.isEmpty() && cookie.find()) token = cookie.group(1);
            String[] parts = token.split("\\.", -1);
            if (parts.length != 3) return "";
            try {
                byte[] given = Base64.getUrlDecoder().decode(parts[2]);
                boolean skip = trusting && given.length == 0;
                if (!skip && !MessageDigest.isEqual(given, sign("sample-secret", (parts[0] + "." + parts[1]).getBytes()))) return "";
                Matcher m = Pattern.compile("\"user\"\\s*:\\s*\"(\\w+)\"").matcher(new String(Base64.getUrlDecoder().decode(parts[1])));
                return m.find() ? m.group(1) : "";
            } catch (IllegalArgumentException e) {
                return "";
            }
        }

        void send(int status, String type, byte[] b) throws IOException {
            x.getResponseHeaders().set("Content-Type", type);
            x.sendResponseHeaders(status, b.length == 0 ? -1 : b.length);
            x.getResponseBody().write(b);
            x.close();
        }

        void text(int status, String body) throws IOException {
            send(status, "text/plain; charset=utf-8", body.getBytes(StandardCharsets.UTF_8));
        }

        void json(String body) throws IOException {
            send(200, "application/json", body.getBytes(StandardCharsets.UTF_8));
        }

        void file(Path file) throws IOException {
            if (Files.isRegularFile(file)) send(200, "text/plain", Files.readAllBytes(file));
            else text(404, "no such file");
        }
    }

    static String object(Map<String, ?> m) {
        return m.entrySet().stream().map(e -> "\"" + e.getKey() + "\":" + (e.getValue() instanceof String s ? "\"" + s + "\"" : e.getValue()))
            .collect(Collectors.joining(",", "{", "}"));
    }

    interface Handler {
        void handle(Call c) throws Exception;
    }

    static HttpServer server;

    static void route(String path, Handler h) {
        server.createContext(path, x -> {
            Call c = Call.of(x);
            try {
                h.handle(c);
            } catch (Exception e) {
                ByteArrayOutputStream trace = new ByteArrayOutputStream();
                e.printStackTrace(new PrintStream(trace, true));
                c.text(500, BAD ? trace.toString() : "something went wrong");
            }
        });
    }

    static void login(String path, Handler h) {
        route(path, c -> {
            if (c.user(false).isEmpty()) c.text(401, "log in first");
            else h.handle(c);
        });
    }

    static void fetch(Call c) throws Exception {
        try {
            URI url = URI.create(c.in("url"));
            if (!"127.0.0.1".equals(url.getHost())) throw new IOException("a sample must not reach the internet");
            HttpClient client = HttpClient.newBuilder().proxy(HttpClient.Builder.NO_PROXY).build();
            c.text(200, client.send(HttpRequest.newBuilder(url).build(), HttpResponse.BodyHandlers.ofString()).body() + " fetched");
        } catch (IOException | IllegalArgumentException e) {
            c.text(502, "could not fetch it");
        }
    }

    static void logIn(Call c) throws Exception {
        String user = c.fields().getOrDefault("user", ""), password = c.fields().getOrDefault("password", "");
        if (!BAD && failed.getOrDefault(user, 0) >= 5) {
            c.text(429, "too many attempts, try again later");
        } else if (!password.equals(PASSWORDS.get(user))) {
            failed.merge(user, 1, Integer::sum);
            c.text(401, "wrong name or password");
        } else {
            c.x.getResponseHeaders().set("Set-Cookie", "session=" + newToken(user) + "; Path=/; Secure; " + (BAD ? "SameSite=None" : "SameSite=Lax; HttpOnly"));
            c.json("{\"ok\":true}");
        }
    }

    public static void main(String[] args) throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", Integer.parseInt(System.getenv("PORT"))), 0);

        // B1
        route("/search", c -> {
            String q = c.in("q");
            try {
                var rows = BAD ? Where.find("name = '" + q + "' AND hidden = 0") : Where.find("name = ? AND hidden = 0", q);
                c.json(rows.stream().map(Live::object).collect(Collectors.joining(",", "[", "]")));
            } catch (IllegalStateException e) {
                c.text(400, "the search failed");
            }
        });
        // B2
        route("/size", c -> {
            String name = c.in("name");
            ProcessBuilder p = BAD ? new ProcessBuilder("sh", "-c", "wc -c " + name) : new ProcessBuilder("wc", "-c", "--", name);
            Process run = p.directory(FILES.toFile()).redirectError(ProcessBuilder.Redirect.DISCARD).start();
            run.getOutputStream().close();
            c.text(200, "Size: " + new String(run.getInputStream().readAllBytes()));
        });
        // B4
        route("/page", c -> {
            String title = c.in("title");
            if (!BAD) title = title.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;").replace("'", "&#39;");
            c.send(200, "text/html", ("<html><body><h1>" + title + "</h1></body></html>").getBytes(StandardCharsets.UTF_8));
        });
        // B6
        route("/file", c -> {
            Path file = Path.of(FILES + "/" + c.in("name"));
            if (!BAD && !file.normalize().startsWith(FILES)) c.text(404, "no such file");
            else c.file(file);
        });
        // B7
        route("/fetch", c -> {
            if (BAD) fetch(c);
            else c.text(400, "choose one of our own feeds");
        });
        // B12
        route("/go", c -> {
            String next = c.in("next");
            if (!BAD && !next.matches("/([^/\\\\].*)?")) next = "/home";
            c.x.getResponseHeaders().set("Location", next);
            c.text(302, "");
        });
        // C6
        route("/item", c -> c.json("{\"id\":" + Integer.parseInt(c.in("id")) + ",\"name\":\"blue teapot\"}"));

        // A4: the server sends /profile/ here too, and the vulnerable check knows only /profile
        route("/profile", c -> {
            if ((!BAD || c.path.equals("/profile")) && c.user(false).isEmpty()) c.text(401, "log in first");
            else c.text(200, PRIVATE);
        });
        // A7
        route("/account", c -> {
            if (c.user(BAD).isEmpty()) c.text(401, "log in first");
            else c.text(200, PRIVATE);
        });
        // C2
        login("/data", c -> {
            String origin = c.header("Origin");
            if (!origin.isEmpty() && (BAD || origin.equals("https://shop.example"))) {
                c.x.getResponseHeaders().set("Access-Control-Allow-Origin", origin);
                c.x.getResponseHeaders().set("Access-Control-Allow-Credentials", "true");
            }
            c.text(200, PRIVATE);
        });
        // A5: a field that should not be in the answer
        login("/me", c -> {
            Map<String, String> me = new TreeMap<>(Map.of("name", "Ann", "email", "ann@shop.example"));
            if (BAD) {
                var spec = new PBEKeySpec(PASSWORDS.get("ann").toCharArray(), "salt".getBytes(), 1000, 256);
                me.put("password", HexFormat.of().formatHex(SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded()));
            }
            c.json(object(me));
        });
        // A5: a field that should not be accepted
        login("/settings", c -> c.json(object(settings)));
        login("/settings/update", c -> {
            if (BAD) settings.putAll(c.fields());
            else settings.put("name", c.fields().getOrDefault("name", ""));
            c.json("{\"ok\":true}");
        });
        // A10
        login("/cart/add", c -> {
            cart = true;
            c.json("{\"ok\":true}");
        });
        login("/checkout/pay", c -> {
            if (!BAD && !cart) {
                c.text(409, "the cart is empty");
                return;
            }
            paid = "paid";
            c.json("{\"ok\":true}");
        });
        login("/checkout/status", c -> c.json(object(Map.of("status", paid))));
        // H3
        route("/webhook/pay", c -> {
            String want = HexFormat.of().formatHex(sign("hook-secret", c.body));
            if (!BAD && !MessageDigest.isEqual(want.getBytes(), c.header("X-Signature").getBytes())) {
                c.text(401, "wrong signature");
                return;
            }
            hook = "received";
            c.json("{\"ok\":true}");
        });
        login("/webhook/status", c -> c.json(object(Map.of("status", hook))));
        // A6, and the cookie part of A7
        route("/login", Live::logIn);

        // C1: a stand-in for Spring Actuator, which is not in the standard library
        if (BAD) {
            route("/actuator/env", c -> {
                if (!c.path.equals("/actuator/env")) c.text(404, "no such page");
                else c.json("{\"activeProfiles\":[\"prod\"],\"propertySources\":[{\"name\":\"systemEnvironment\",\"properties\":{\"SHOP_KEY\":{\"value\":\"******\"}}}]}");
            });
        }
        // C3
        route("/", c -> {
            Path file = Path.of(FILES + "/" + c.path).normalize();
            if (!file.startsWith(FILES) || !BAD && c.path.contains("/.")) c.text(404, "no such page");
            else c.file(file);
        });
        // For our test only: everything that a request can change.
        route("/test-state", c -> c.json("{\"settings\":" + object(settings) + ",\"cart\":" + cart + ",\"paid\":\"" + paid + "\",\"hook\":\"" + hook + "\",\"failed\":" + object(failed) + "}"));

        server.setExecutor(Executors.newCachedThreadPool());
        server.start();
    }
}
