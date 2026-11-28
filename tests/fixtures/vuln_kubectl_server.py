"""VULNERABLE fixture: kubectl MCP server. argv-guard self-tests only.

Mirrors the mcp-server-kubernetes CVEs: a tool-controlled argument reaches kubectl
as a positional token, so '--server=' / '--kubeconfig=' injection is possible.
"""
import subprocess


def kubectl_get(resource: str, name: str):
    # both resource and name are positional and tainted
    return subprocess.run(["kubectl", "get", resource, name], capture_output=True)


def port_forward(pod: str, ports: str):
    return subprocess.Popen(["kubectl", "port-forward", pod, ports])


def kubectl_bool_flag_positional(name: str):
    # #6/#7 ROLE: 'name' follows the BOOLEAN flag --all-namespaces, so it is a bare
    # positional (injectable into --server/--kubeconfig/...), not the value of that
    # flag. Before the fix it was roled option_value and silently dropped.
    return subprocess.run(["kubectl", "get", "--all-namespaces", name])


def kubectl_logs_follow_positional(name: str):
    # #6/#7 subcommand-scoped arity: in `kubectl logs`, -f is the BOOLEAN --follow,
    # so 'name' after it is a bare positional, not a filename value. (-f IS
    # value-taking for apply/delete/create, which is why the table is per-verb.)
    return subprocess.run(["kubectl", "logs", "-f", name])
