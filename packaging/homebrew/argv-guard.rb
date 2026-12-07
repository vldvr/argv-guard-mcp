class ArgvGuard < Formula
  include Language::Python::Virtualenv

  desc "Multi-language SAST, Lethal Trifecta auditor, OAuth 2.1 checker, and runtime firewall for MCP servers"
  homepage "https://github.com/vldvr/argv-guard-mcp"
  url "https://files.pythonhosted.org/packages/d7/76/b85f12c0613706f3b5a70d7814dc386953f726b0175ea209543738f216a4/argv_guard-4.0.0.tar.gz"
  sha256 "f1ad1035fc22a136516e14c0485be137fd11d9fe276b177eb6fd0af0f72abf21"
  license "MIT"

  depends_on "python@3.12"

  def install
    virtualenv_install_with_resources
  end

  test do
    assert_match "4.0.0", shell_output("#{bin}/argv-guard --version")
  end
end
