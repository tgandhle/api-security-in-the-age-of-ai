#!/usr/bin/env python3
"""Module 26 lab: design review.

The other twenty-six labs each demonstrated one thing going wrong. This one
is the job: take a described system, run the course's checklist against it,
and produce something a team can act on.

The useful part is not the findings. It is Part C. A design document answers
some of the questions a reviewer asks and is silent on the rest, and the
silence is where reviews go wrong, because an unanswered question looks
exactly like a passed one in a summary. This harness keeps them apart and
counts them separately.

Part A is the design as a set of answered and unanswered facts. Part B is
the findings, ordered. Part C is what the design does not say. Part D
applies the remediation a team would realistically do first and measures
what is left. Part E is the review's own coverage, which is the paragraph
that belongs at the top of the report.

The rule table below is the lab. To review your own system, describe it in
DESIGN using the values ALLOWED lists for each fact. A value outside its list
is not guessed at: the rule is blocked and reported in Part C as invalid,
with the severity it carries, the same as a fact the design leaves out. The
output is a starting list for a reviewer, not a completed security review.

Needs nothing beyond Python 3.

Exit codes: 0 all checks matched, 1 a check did not match.
"""
import sys

UNKNOWN = None

# The system under review. Each key is a question a reviewer asks; the value
# is what the design document says. UNKNOWN means the document is silent.
DESIGN = {
    "name": "ExampleAir assistant platform",
    # Part 1, proving who is calling
    "key_storage": "secrets-manager",
    "token_audience_checked": False,
    "credential_inventory": UNKNOWN,
    # Part 2, deciding what they may do
    "object_check": "after-load",
    "list_filter": UNKNOWN,
    "response_fields": "declared-list",
    "idempotency": "none",
    # Part 3, edges and boundaries
    "services_authenticate_themselves": UNKNOWN,
    "limits_before_parser": UNKNOWN,
    "egress_allowlist": False,
    "rate_limit_store": "per-instance",
    "webhook_verification": "signature+timestamp",
    "versions_reachable": 3,
    "versions_documented": 2,
    # Part 4, AI and agents
    "agent_calls_downstream": "passthrough",
    "mcp_audience_validation": False,
    "a2a_card_trust": "fetched-key",
    "tool_dispatch": "deny-by-default",
    "model_holds_credential": True,
    "approval_binds": "proposal-id",
    "system_prompt_has_credential": True,
    "prompt_context": "whole-record",
    "retrieval_filter": "post",
    "memory_provenance": False,
    "retrieval_logging": UNKNOWN,
}

# check id, severity, module, the fact it depends on, test, finding.
# The finding text is this lab's wording of the item, turned into a failure.
# Every id, severity and module number below matches the module page that
# defines it. Module numbers are the site's: the primer is 0, this lab is 26.
RULES = [
    ("api-keys-04", "High", 1, "key_storage",
     lambda d: d["key_storage"] != "secrets-manager",
     "Callers do not retrieve their API keys from a secrets manager"),
    ("jwt-02", "High", 5, "token_audience_checked",
     lambda d: not d["token_audience_checked"],
     "The audience is not validated against this service's own identifier"),
    ("life-01", "Medium", 8, "credential_inventory",
     lambda d: not d["credential_inventory"],
     "The credential register has not been reconciled against the systems"),
    ("bola-01", "Critical", 9, "object_check",
     lambda d: d["object_check"] != "after-load",
     "Handlers do not compare the caller with the owner on the loaded object"),
    ("bola-03", "Critical", 9, "list_filter",
     lambda d: d["list_filter"] != "in-query",
     "List endpoints do not filter by the caller in the query"),
    ("prop-04", "Critical", 10, "response_fields",
     lambda d: d["response_fields"] != "declared-list",
     "Responses are not built from a declared field list"),
    ("flow-01", "High", 11, "idempotency",
     lambda d: d["idempotency"] == "none",
     "Non-idempotent operations accept no idempotency key"),
    ("flow-04", "High", 11, "idempotency",
     lambda d: d["idempotency"] == "key-unscoped",
     "Idempotency keys are not scoped to the caller and bound to the payload"),
    ("gw-01", "High", 12, "services_authenticate_themselves",
     lambda d: not d["services_authenticate_themselves"],
     "Services do not authenticate for themselves on every path"),
    ("ctr-02", "High", 13, "limits_before_parser",
     lambda d: not d["limits_before_parser"],
     "Request limits do not run before the parser"),
    ("out-06", "Critical", 14, "egress_allowlist",
     lambda d: not d["egress_allowlist"],
     "Outbound schemes and hosts are not allowlisted by exact match"),
    ("rate-01", "Medium", 15, "rate_limit_store",
     lambda d: d["rate_limit_store"] != "shared",
     "Rate limit counters are not held in a store every instance shares"),
    ("hook-01", "High", 16, "webhook_verification",
     lambda d: d["webhook_verification"] != "signature+timestamp",
     "The webhook signature does not cover the timestamp"),
    # ver-01 compares counts, because DESIGN records counts. Three versions
    # reachable and three documented, but not the same three, passes it; a
    # real review compares the two lists.
    ("ver-01", "Medium", 18, "versions_reachable",
     lambda d: d["versions_reachable"] > d["versions_documented"],
     "More versions answer than the documentation lists, so the list did not "
     "come from the network"),
    ("dlg-01", "High", 19, "agent_calls_downstream",
     lambda d: d["agent_calls_downstream"] == "passthrough",
     "A service forwards a user's token outside the audience it was issued for"),
    ("mcp-01", "High", 20, "mcp_audience_validation",
     lambda d: not d["mcp_audience_validation"],
     "The MCP server does not validate that each token's audience is itself"),
    ("a2a-01", "High", 21, "a2a_card_trust",
     lambda d: d["a2a_card_trust"] != "pinned-key",
     "Agent cards are not verified against an out-of-band key per counterparty"),
    ("inj-01", "Critical", 22, "tool_dispatch",
     lambda d: d["tool_dispatch"] != "deny-by-default",
     "Tools are not dispatched from a deny-by-default table"),
    ("inj-02", "Critical", 22, "model_holds_credential",
     lambda d: d["model_holds_credential"],
     "Tool credentials are held by the model, not the application"),
    ("apv-01", "High", 23, "approval_binds",
     lambda d: d["approval_binds"] != "parameters",
     "Approvals bind a proposal identifier rather than the parameters"),
    ("ctx-01", "Critical", 24, "system_prompt_has_credential",
     lambda d: d["system_prompt_has_credential"],
     "A credential appears in a system prompt"),
    ("ctx-02", "High", 24, "prompt_context",
     lambda d: d["prompt_context"] != "allowlist",
     "Prompt context is not built from a per-task field allowlist"),
    ("ret-01", "Medium", 25, "retrieval_filter",
     lambda d: d["retrieval_filter"] != "pre",
     "The permission filter is applied to the result, not the corpus"),
    ("ret-05", "High", 25, "memory_provenance",
     lambda d: not d["memory_provenance"],
     "Memory writes do not record their source document and origin"),
    ("ret-08", "High", 25, "retrieval_logging",
     lambda d: not d["retrieval_logging"],
     "Retrieval activity is not logged with a stated retention"),
]

RANK = {"Critical": 0, "High": 1, "Medium": 2}

# The values each fact may take: bool for true or false, int for a count of
# zero or more, or the set of words the rules are written for. A value
# outside this table is invalid, and a rule that reads it is blocked rather
# than evaluated, because a rule that guessed at "no" or "not checked" would
# pass it. A fact with no entry here is invalid too: add one with its rule.
ALLOWED = {
    "key_storage": {"secrets-manager", "environment", "config-file",
                    "source-code"},
    "token_audience_checked": bool,
    "credential_inventory": bool,
    "object_check": {"after-load", "before-load", "none"},
    "list_filter": {"in-query", "after-fetch", "in-client"},
    "response_fields": {"declared-list", "whole-object"},
    "idempotency": {"none", "key-scoped-and-bound", "key-unscoped"},
    "services_authenticate_themselves": bool,
    "limits_before_parser": bool,
    "egress_allowlist": bool,
    "rate_limit_store": {"per-instance", "shared"},
    "webhook_verification": {"none", "signature", "signature+timestamp"},
    "versions_reachable": int,
    "versions_documented": int,
    "agent_calls_downstream": {"passthrough", "token-exchange"},
    "mcp_audience_validation": bool,
    "a2a_card_trust": {"fetched-key", "pinned-key", "none"},
    "tool_dispatch": {"deny-by-default", "allow-by-default"},
    "model_holds_credential": bool,
    "approval_binds": {"proposal-id", "parameters"},
    "system_prompt_has_credential": bool,
    "prompt_context": {"whole-record", "allowlist"},
    "retrieval_filter": {"pre", "post"},
    "memory_provenance": bool,
    "retrieval_logging": bool,
}

# Rules whose test reads a second fact. Such a rule is blocked when either
# fact is missing or invalid, so no test ever runs on an answer the design
# did not give or the rules cannot read.
ALSO_NEEDS = {"ver-01": ("versions_documented",)}


def problem(design, name):
    """Why a rule cannot use this fact: "missing", "invalid", or None."""
    value = design.get(name, UNKNOWN)
    if value is UNKNOWN:
        return "missing"
    kind = ALLOWED.get(name)
    if kind is bool:
        usable = isinstance(value, bool)
    elif kind is int:
        usable = (isinstance(value, int) and not isinstance(value, bool)
                  and value >= 0)
    elif isinstance(kind, set):
        usable = isinstance(value, str) and value in kind
    else:
        usable = False
    return None if usable else "invalid"


def missing_fact(design, check_id, fact):
    """The first fact this rule reads that it cannot use, and why, or None."""
    for name in (fact,) + ALSO_NEEDS.get(check_id, ()):
        reason = problem(design, name)
        if reason is not None:
            return name, reason
    return None


def review(design):
    """Return findings, and separately the questions the design never answers."""
    findings, unanswered = [], []
    for check_id, severity, module, fact, test, text in RULES:
        gap = missing_fact(design, check_id, fact)
        if gap is not None:
            unanswered.append((check_id, severity, module, gap[0], text, gap[1]))
            continue
        if test(design):
            findings.append((check_id, severity, module, text))
    findings.sort(key=lambda f: (RANK[f[1]], f[0]))
    unanswered.sort(key=lambda u: (RANK[u[1]], u[0]))
    return findings, unanswered


def by_severity(findings):
    out = {}
    for _, severity, _, _ in findings:
        out[severity] = out.get(severity, 0) + 1
    return out


def coverage(design):
    """Each module in exactly one list: every rule evaluated, some evaluated
    and some blocked, or none evaluated. A partly assessed module is never
    reported as fully assessed, so it can never be reported as clean."""
    evaluated, blocked = set(), set()
    for check_id, severity, module, fact, test, text in RULES:
        if missing_fact(design, check_id, fact) is not None:
            blocked.add(module)
        else:
            evaluated.add(module)
    return (sorted(evaluated - blocked), sorted(evaluated & blocked),
            sorted(blocked - evaluated))


RESULTS = []


def check(label, expected, actual):
    RESULTS.append((label, expected, actual))
    print("%2d. %-56s %s" % (len(RESULTS), label, actual))


def main():
    print("system under review: %s" % DESIGN["name"])
    print("rules in the checklist harness: %d" % len(RULES))
    print()

    findings, unanswered = review(DESIGN)

    print("Part A: what the design document says, and does not.")
    facts = [k for k in DESIGN if k != "name"]
    check("facts the harness asks about", "25", str(len(facts)))
    check("  answered in the design", "20",
          str(len([k for k in facts if DESIGN[k] is not UNKNOWN])))
    check("  left unanswered", "5",
          str(len([k for k in facts if DESIGN[k] is UNKNOWN])))
    check("rules that could be evaluated", "20", str(len(RULES)
                                                    - len(unanswered)))
    check("rules blocked on a missing answer", "5", str(len(unanswered)))

    print()
    print("Part B: findings, worst first.")
    check("findings raised", "14", str(len(findings)))
    counts = by_severity(findings)
    check("  critical", "3", str(counts.get("Critical", 0)))
    check("  high", "8", str(counts.get("High", 0)))
    check("  medium", "3", str(counts.get("Medium", 0)))
    check("the first finding", "ctx-01",
          findings[0][0] if findings else "none raised")
    order = [RANK[f[1]] for f in findings]
    check("  findings are ordered worst first", "yes",
          "yes" if order == sorted(order) else "no")
    check("  the last finding's severity", "Medium",
          findings[-1][1] if findings else "none raised")
    check("  what the first finding says",
          "A credential appears in a system prompt",
          findings[0][3] if findings else "none raised")
    criticals = [f[0] for f in findings if f[1] == "Critical"]
    check("critical check ids, in order",
          "['ctx-01', 'inj-02', 'out-06']", str(criticals))
    # The grouping is counted over Critical and High together. Three
    # Criticals are too few to show where the findings cluster.
    serious = [f for f in findings if f[1] in ("Critical", "High")]
    check("critical or high findings from Part 4", "8",
          str(len([f for f in serious if f[2] >= 19])))
    check("  and from Parts 1 to 3", "3",
          str(len([f for f in serious if f[2] < 19])))

    print()
    print("Part C: the questions the design does not answer.")
    check("unanswered questions", "5", str(len(unanswered)))
    check("  their check ids",
          "['bola-03', 'ctr-02', 'gw-01', 'ret-08', 'life-01']",
          str([u[0] for u in unanswered]))
    check("  the facts they needed",
          "['list_filter', 'limits_before_parser', "
          "'services_authenticate_themselves', "
          "'retrieval_logging', 'credential_inventory']",
          str([u[3] for u in unanswered]))
    check("  severity of the worst one", "Critical",
          unanswered[0][1] if unanswered else "none recorded")
    check("if they were counted as passes, findings would read", "14",
          str(len(findings)))
    check("  and the review would be silent about", "5", str(len(unanswered)))
    check("the honest total of open items", "19",
          str(len(findings) + len(unanswered)))

    print()
    print("Part D: the remediation a team does first, and what is left.")
    # Six changes, each one a configuration or a small code change.
    fixed = dict(DESIGN,
                 token_audience_checked=True,
                 mcp_audience_validation=True,
                 system_prompt_has_credential=False,
                 model_holds_credential=False,
                 prompt_context="allowlist",
                 retrieval_filter="pre")
    after, still_unanswered = review(fixed)
    check("findings after six changes", "8", str(len(after)))
    check("  critical remaining", "1",
          str(by_severity(after).get("Critical", 0)))
    check("  removed by those changes", "6",
          str(len(findings) - len(after)))
    check("critical ids remaining", "['out-06']",
          str([f[0] for f in after if f[1] == "Critical"]))
    check("  unanswered questions, unchanged", "5", str(len(still_unanswered)))
    # Every change above was a setting or a few lines, chosen by effort.
    # Six of the eight findings left need a design decision: key
    # distribution for agent cards, what an approval binds, a token
    # exchange, an idempotency key, a shared rate limit store, and a version
    # retirement. One Critical, out-06, is still open as well. A list
    # ordered by effort is not a list ordered by severity, and that is the
    # difference worth reporting.
    after_serious = [f for f in after if f[1] in ("Critical", "High")]
    check("critical or high the six changes removed", "5",
          str(len(serious) - len(after_serious)))
    check("  critical or high left", "6", str(len(after_serious)))
    check("  is ret-01 among them", "no",
          "yes" if "ret-01" in [f[0] for f in after] else "no")

    print()
    print("Part E: what this review did and did not cover.")
    assessed, partial, blocked = coverage(DESIGN)
    check("modules fully assessed", "14", str(len(assessed)))
    check("modules blocked on a missing answer", "3", str(len(blocked)))
    check("  which ones", "[8, 12, 13]", str(blocked))
    check("modules partly assessed, named", "[9, 25]", str(partial))
    modules_with_findings = sorted({f[2] for f in findings})
    check("modules with at least one finding", "12",
          str(len(modules_with_findings)))
    clean = sorted(set(assessed) - set(modules_with_findings))
    check("modules assessed and clean", "[1, 10, 16]", str(clean))
    check("  so the report's first line is", "19 open items, 5 unanswerable",
          "%d open items, %d unanswerable"
          % (len(findings) + len(unanswered), len(unanswered)))

    failures = [r for r in RESULTS if r[2] != r[1]]
    print()
    if failures:
        print("%d check(s) did not match the expected outcome:" % len(failures))
        for label, expected, actual in failures:
            print("  %s: expected %s, got %s" % (label, expected, actual))
        return 1
    print("all lab checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
