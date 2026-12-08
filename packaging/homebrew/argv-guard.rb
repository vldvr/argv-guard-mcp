class ArgvGuard < Formula
  include Language::Python::Virtualenv

  desc "Multi-language SAST, Lethal Trifecta auditor, OAuth 2.1 checker, and runtime firewall for MCP servers"
  homepage "https://github.com/vldvr/argv-guard-mcp"
  url "https://files.pythonhosted.org/packages/b2/78/e10c220246e7f08912ccbb1faaefa1b80739099d078707d5756f3d315146/argv_guard-4.1.0.tar.gz"
  sha256 "137f5b969046aae5592c83c6992409521d85a7949d9b1459c3dba193acc88262"
  license "MIT"

  depends_on "python@3.12"

  def install
    virtualenv_install_with_resources
  end

  test do
    assert_match "4.1.0", shell_output("#{bin}/argv-guard --version")
  end
end
