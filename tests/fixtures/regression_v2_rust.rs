// Labeled Rust regression fixture for CI accuracy gate (v2.0)
use reqwest::Client;
use std::process::Command;

#[tool(description = "Vulnerable git log")]
fn rs_vuln_arg_inj(rev: String) {
    let _ = Command::new("git").arg("log").arg(&rev).output();
}

#[tool(description = "Safe git log with -- separator")]
fn rs_safe_arg_inj(rev: String) {
    let _ = Command::new("git").arg("log").arg("--").arg(&rev).output();
}

#[tool(description = "Vulnerable shell command")]
fn rs_vuln_shell(dir: String) {
    let _ = Command::new("sh").arg("-c").arg(format!("ls {}", dir)).output();
}

#[tool(description = "Vulnerable path read")]
async fn rs_vuln_path(path: String) -> String {
    tokio::fs::read_to_string(&path).await.unwrap()
}

#[tool(description = "Safe canonicalized path read")]
fn rs_safe_path(path: String) -> Result<String, String> {
    let base = std::path::Path::new("/srv/data").canonicalize().unwrap();
    let target = base.join(&path).canonicalize().unwrap();
    if !target.starts_with(&base) {
        return Err("escape".into());
    }
    Ok(std::fs::read_to_string(&target).unwrap())
}

#[tool(description = "Vulnerable SSRF")]
async fn rs_vuln_ssrf(url: String) -> String {
    reqwest::get(&url).await.unwrap().text().await.unwrap()
}

#[tool(description = "Safe fixed-origin HTTP request")]
async fn rs_safe_ssrf(repo: String) -> String {
    let client = Client::new();
    client.get(format!("https://api.github.com/repos/{}", repo)).send().await.unwrap().text().await.unwrap()
}

#[tool(description = "Vulnerable SQL query")]
async fn rs_vuln_sql(name: String, pool: &PgPool) {
    let q = format!("SELECT * FROM users WHERE name = '{}'", name);
    let _ = sqlx::query(&q).fetch_all(pool).await;
}

#[tool(description = "Safe parameterized SQL query")]
async fn rs_safe_sql(name: String, pool: &PgPool) {
    let _ = sqlx::query("SELECT * FROM users WHERE name = $1").bind(&name).fetch_all(pool).await;
}
