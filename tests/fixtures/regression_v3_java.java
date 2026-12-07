import java.nio.file.*;
import java.sql.*;
import org.springframework.ai.tool.annotation.Tool;
import org.springframework.web.client.RestTemplate;

public class RegressionV3Java {
    private final RestTemplate rest = new RestTemplate();

    @Tool(name = "java_vuln_arg_inj")
    public String vulnArgInj(String branch) throws Exception {
        new ProcessBuilder("git", "log", branch).start();
        return "ok";
    }

    @Tool(name = "java_safe_arg_inj")
    public String safeArgInj(String branch) throws Exception {
        new ProcessBuilder("git", "log", "--", branch).start();
        return "ok";
    }

    @Tool(name = "java_vuln_shell")
    public void vulnShell(String cmd) throws Exception {
        new ProcessBuilder("sh", "-c", cmd).start();
    }

    @Tool(name = "java_vuln_path")
    public String vulnPath(String relPath) throws Exception {
        return Files.readString(Path.of(relPath));
    }

    @Tool(name = "java_safe_path")
    public String safePath(String relPath) throws Exception {
        Path base = Path.of("/srv/data");
        Path resolved = base.resolve(relPath).normalize();
        if (!resolved.startsWith(base)) throw new SecurityException();
        return Files.readString(resolved);
    }

    @Tool(name = "java_vuln_ssrf")
    public String vulnSsrf(String url) {
        return rest.getForObject(url, String.class);
    }

    @Tool(name = "java_safe_ssrf")
    public String safeSsrf(String id) {
        return rest.getForObject("https://api.example.com/v1/" + id, String.class);
    }

    @Tool(name = "java_vuln_sql")
    public void vulnSql(String name, Statement stmt) throws Exception {
        stmt.executeQuery("SELECT * FROM users WHERE name = '" + name + "'");
    }

    @Tool(name = "java_safe_sql")
    public void safeSql(String name, Connection conn) throws Exception {
        var ps = conn.prepareStatement("SELECT * FROM users WHERE name = ?");
        ps.setString(1, name);
        ps.executeQuery();
    }
}
