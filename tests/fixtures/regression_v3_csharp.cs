using System.ComponentModel;
using System.Data.SqlClient;
using System.Diagnostics;
using System.IO;
using System.Net.Http;
using System.Threading.Tasks;
using ModelContextProtocol.Server;

[McpServerToolType]
public class RegressionV3CSharp
{
    private readonly HttpClient _http = new HttpClient();

    [McpServerTool(Name = "cs_vuln_arg_inj")]
    public string VulnArgInj(string branch)
    {
        Process.Start("git", $"log {branch}");
        return "ok";
    }

    [McpServerTool(Name = "cs_safe_arg_inj")]
    public string SafeArgInj(string branch)
    {
        if (branch.StartsWith("-")) return "blocked";
        Process.Start("git", $"log {branch}");
        return "ok";
    }

    [McpServerTool(Name = "cs_vuln_shell")]
    public string VulnShell(string cmd)
    {
        Process.Start("bash", $"-c {cmd}");
        return "ok";
    }

    [McpServerTool(Name = "cs_vuln_path")]
    public string VulnPath(string relPath)
    {
        return File.ReadAllText(relPath);
    }

    [McpServerTool(Name = "cs_safe_path")]
    public string SafePath(string relPath)
    {
        var full = Path.GetFullPath(Path.Combine("/srv/data", relPath));
        if (!full.StartsWith("/srv/data/")) return "";
        return File.ReadAllText(full);
    }

    [McpServerTool(Name = "cs_vuln_ssrf")]
    public async Task<string> VulnSsrf(string url)
    {
        return await _http.GetStringAsync(url);
    }

    [McpServerTool(Name = "cs_safe_ssrf")]
    public async Task<string> SafeSsrf(string id)
    {
        return await _http.GetStringAsync($"https://api.example.com/v1/{id}");
    }

    [McpServerTool(Name = "cs_vuln_sql")]
    public void VulnSql(string name, SqlConnection conn)
    {
        var cmd = new SqlCommand($"SELECT * FROM users WHERE name = '{name}'", conn);
        cmd.ExecuteReader();
    }

    [McpServerTool(Name = "cs_safe_sql")]
    public void SafeSql(string name, SqlConnection conn)
    {
        var cmd = new SqlCommand("SELECT * FROM users WHERE name = @name", conn);
        cmd.Parameters.AddWithValue("@name", name);
        cmd.ExecuteReader();
    }
}
