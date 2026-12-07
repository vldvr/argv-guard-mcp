import java.io.File
import org.springframework.ai.tool.annotation.Tool

class RegressionV3Kotlin {
    @Tool(name = "kt_vuln_arg_inj")
    fun vulnArgInj(branch: String): String {
        ProcessBuilder("git", "log", branch).start()
        return "ok"
    }

    @Tool(name = "kt_safe_arg_inj")
    fun safeArgInj(branch: String): String {
        if (branch.startsWith("-")) return "blocked"
        ProcessBuilder("git", "log", branch).start()
        return "ok"
    }

    @Tool(name = "kt_vuln_path")
    fun vulnPath(path: String): String {
        return File(path).readText()
    }
}
