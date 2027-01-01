import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.util.List;
import java.util.stream.Collectors;

public class App {
    record Row(String id, String owner, String what) {
        String json() {
            return "{\"id\":\"" + id + "\",\"owner\":\"" + owner + "\",\"what\":\"" + what + "\"}";
        }
    }

    static final boolean BAD = "1".equals(System.getenv("VULNERABLE"));
    static final List<Row> ORDERS = List.of(new Row("101", "ann", "blue teapot"), new Row("102", "ben", "red kettle"));
    static final List<Row> INVOICES = List.of(new Row("a7f3", "ann", "81.50 euro"), new Row("b2c9", "ben", "12.00 euro"));

    static void send(HttpExchange x, int status, String body) throws IOException {
        byte[] b = body.getBytes("UTF-8");
        x.getResponseHeaders().set("Content-Type", "application/json");
        x.sendResponseHeaders(status, b.length);
        x.getResponseBody().write(b);
        x.close();
    }

    static void rows(HttpServer s, String path, List<Row> rows, boolean strangers) {
        s.createContext(path, x -> {
            String user = String.valueOf(x.getRequestHeaders().getFirst("Authorization")).replace("Bearer ", "");
            boolean known = !user.equals("null");
            String id = x.getRequestURI().getPath().substring(path.length()).replace("/", "");
            if (!known && !(strangers && !id.isEmpty())) {
                send(x, 401, "{\"error\":\"log in first\"}");
            } else if (id.isEmpty()) {
                send(x, 200, rows.stream().filter(r -> r.owner.equals(user)).map(Row::json).collect(Collectors.joining(",", "[", "]")));
            } else {
                // A refusal is sent as 200, as many older apps do.
                send(x, 200, rows.stream().filter(r -> r.id.equals(id) && (BAD || r.owner.equals(user))).map(Row::json).findFirst()
                    .orElse("{\"success\":false,\"message\":\"no such thing\"}"));
            }
        });
    }

    public static void main(String[] args) throws IOException {
        HttpServer s = HttpServer.create(new InetSocketAddress("127.0.0.1", Integer.parseInt(System.getenv("PORT"))), 0);
        rows(s, "/orders", ORDERS, false);
        rows(s, "/invoices", INVOICES, BAD);
        s.createContext("/admin/report", x -> {
            String user = String.valueOf(x.getRequestHeaders().getFirst("Authorization")).replace("Bearer ", "");
            boolean ok = user.equals("root") || BAD && !user.equals("null");
            send(x, ok && x.getRequestURI().getPath().equals("/admin/report") ? 200 : 403, ok ? "{\"revenue\":93500,\"customers\":\"ann, ben\"}" : "{\"error\":\"admins only\"}");
        });
        s.start();
    }
}
