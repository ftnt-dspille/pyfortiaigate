from pyfortiaigate import FortiAIGate


def test_an_organization_viewer_reads_the_whole_organization():
    g = FortiAIGate("https://fortiaigate.example.com", "viewer@example.com", "x" * 8)
    g._role = "org_admin_viewer"
    assert g.org_scope
    assert g.default_workspace() is None
