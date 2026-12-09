import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;

// 連到 Cloudflare 公開檢測網址，只輸出 kex= 與 tls= 兩行（不輸出 IP 等其他欄位）
public class Trace {
    public static void main(String[] args) throws Exception {
        HttpClient c = HttpClient.newHttpClient();
        HttpRequest r = HttpRequest.newBuilder(URI.create("https://www.cloudflare.com/cdn-cgi/trace")).build();
        String body = c.send(r, HttpResponse.BodyHandlers.ofString()).body();
        StringBuilder sb = new StringBuilder();
        for (String line : body.split("\n")) {
            if (line.startsWith("kex=") || line.startsWith("tls=")) sb.append(line).append(' ');
        }
        System.out.println(sb.toString().trim());
    }
}
