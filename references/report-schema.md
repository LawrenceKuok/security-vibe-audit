# Report Schema

Build an internal JSON object first, then render the human report.

## Internal JSON Shape

```json
{
  "app_summary": {
    "type": "multi-tenant SaaS dashboard",
    "stack": ["Next.js", "Supabase", "Vercel"],
    "auth_model": "JWT + cookie hybrid",
    "data_model": "workspace-scoped relational data",
    "deployment_model": "Vercel + managed Postgres",
    "security_maturity": "startup-grade",
    "biggest_problems": [
      "Unscoped record fetches in API routes",
      "JWT stored in localStorage",
      "No meaningful rate limiting"
    ],
    "confidence": 0.87
  },
  "scores": [
    {
      "category": "Authorization and tenant isolation",
      "severity": 10,
      "likelihood": 9,
      "exposure": 8,
      "blast_radius": 9,
      "confidence": 9,
      "summary": "Cross-tenant access is likely via unscoped record fetches",
      "evidence": [
        {
          "file": "src/app/api/targets/[id]/route.ts",
          "reason": "Record lookup by id without org ownership guard"
        }
      ],
      "cross_tenant_data_access": true
    }
  ],
  "top_risks": [
    {
      "title": "Cross-tenant data access through ID tampering",
      "why_it_matters": "One customer can read another customer's records"
    }
  ],
  "findings": [
    {
      "title": "Unscoped tenant record fetch",
      "severity": "High",
      "category": "Authorization and tenant isolation",
      "confidence": 0.93,
      "affected_files": ["src/app/api/targets/[id]/route.ts"],
      "affected_routes": ["GET /api/targets/:id"],
      "why_it_matters": "A direct object reference can cross tenant boundaries",
      "exploit_scenario": "Change the record id and retrieve another customer's object",
      "fix": "Scope record fetches by org_id and current user ownership before returning data"
    }
  ],
  "fix_plan": {
    "today": ["Patch org scoping on all ID-based routes"],
    "this_week": ["Add centralized authz helpers and regression tests"],
    "this_month": ["Add audit logging and abuse detection around admin and export actions"]
  },
  "founder_translation": {
    "how_bad_is_this_really": "This app is demo-safe but not customer-safe.",
    "looks_secure": "Login screens and role labels exist.",
    "actually_secure": "Tenant isolation is weak in server-side handlers.",
    "secure_enough_for_demos": true,
    "secure_enough_for_paid_users": false
  },
  "public_embarrassment_risk": [
    "leaked user records",
    "account takeover",
    "spam abuse"
  ]
}
```

## Required Final Sections

Render the final report in this order:

1. Executive summary
2. 10-category scorecard
3. Top 5 risks
4. Findings list
5. Remediation plan
6. How bad is this really?

Also include:

- exploit scenarios inside the findings list
- overall security posture grade and aggregate label
- confidence caveats and blind spots when relevant

## Executive Summary Requirements

Explain in plain English:

- what the app is
- what stack it uses
- whether it looks hobby-grade, startup-grade, or production-grade
- the three biggest problems

## Scorecard Table

Use these columns:

| Category | Score | Meaning | Evidence | Priority |
| --- | --- | --- | --- | --- |

Use one evidence cell per category that points to the strongest proof, not a wall of text.

## Findings Requirements

Each finding must include:

- title
- severity
- category
- confidence
- affected files or routes
- why it matters
- exploit scenario
- fix

## Founder Translation

End with one blunt paragraph. Prefer statements like:

- "This app is demo-safe but not customer-safe."
- "This app is okay for MVP users but not enterprise."
- "This app is one auth bug away from a breach."

Optional sections when useful:

- founder lie detector
- fastest risk reduction
- public embarrassment risk
