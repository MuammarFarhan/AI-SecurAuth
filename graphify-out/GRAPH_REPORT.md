# Graph Report - AI-SecurAuth  (2026-12-01)

## Corpus Check
- Corpus is ~22,546 words - fits in a single context window. You may not need a graph.

## Summary
- 159 nodes · 328 edges · 13 communities (10 shown, 3 thin omitted)
- Extraction: 84% EXTRACTED · 16% INFERRED · 1% AMBIGUOUS · INFERRED: 52 edges (avg confidence: 0.9)
- Token cost: 0 input · 0 output

## Community Hubs (Navigation)
- Monitor & Risk Simulator UI
- Dashboard & Setup Docs
- Pinterest Design & Login UI
- Flask Routes & DB Query
- Incident Investigation Views
- ML Models & Risk Zones
- Policy Rules & IP Reputation
- Flask App Bootstrap & Imports
- RBAC Settings & Audit UI
- Admin RBAC Mutator Endpoints
- Auth, Audit & Incident APIs
- Session User Context Injection
- Auth & Role Decorator Wrappers

## God Nodes (most connected - your core abstractions)
1. `query()` - 28 edges
2. `login_required()` - 26 edges
3. `log_audit()` - 16 edges
4. `role_required()` - 12 edges
5. `Simulation Form Submit Handler` - 9 edges
6. `Base CSS Pinterest Design Tokens & Typography` - 8 edges
7. `POST Login Form (Username, Password, Submit)` - 7 edges
8. `LiveLogTable` - 7 edges
9. `switch_model()` - 6 edges
10. `update_thresholds()` - 6 edges

## Surprising Connections (you probably didn't know these)
- `POST Login Form (Username, Password, Submit)` --conceptually_related_to--> `Default RBAC User Accounts & Bcrypt Hashing`  [INFERRED]
  templates/login.html → CARA_MENJALANKAN.txt
- `POST Login Form (Username, Password, Submit)` --references--> `Flask 3.0.0 Dependency`  [INFERRED]
  templates/login.html → requirements.txt
- `Rule Toggle Fetch Handler` --semantically_similar_to--> `User List Table`  [INFERRED] [semantically similar]
  templates/policy.html → templates/settings.html
- `SOC KPI Stat Cards (Logins, ATO, Block, MFA, Allow, Incidents)` --conceptually_related_to--> `AI-SecurAuth System`  [INFERRED]
  templates/dashboard.html → CARA_MENJALANKAN.txt
- `Fixed Dark Sidebar & Route Navigation` --shares_data_with--> `Default RBAC User Accounts & Bcrypt Hashing`  [INFERRED]
  templates/base.html → CARA_MENJALANKAN.txt

## Import Cycles
- None detected.

## Hyperedges (group relationships)
- **Pinterest Design System Implementation Across Templates** — design_pinterest_design_system, design_color_palette, design_typography_system, design_shape_border_radius, templates_base_css_design_tokens, templates_base_ui_utility_classes, templates_login_css_tokens, templates_login_card [INFERRED 0.95]
- **SOC Real-Time Monitoring Dashboard Pipeline** — templates_dashboard_template_layout, templates_dashboard_kpi_cards, templates_dashboard_decision_distribution, templates_dashboard_country_table, templates_dashboard_incidents_table, templates_dashboard_render_decision_chart, templates_dashboard_fetchlatest, templates_dashboard_updatetimestamp [EXTRACTED 1.00]
- **AI-SecurAuth Local Deployment & Runtime Stack** — cara_menjalankan_ai_securauth_system, cara_menjalankan_mysql_database_setup, cara_menjalankan_python_env_setup, cara_menjalankan_default_rbac_accounts, requirements_manifest, requirements_flask, requirements_pymysql, requirements_werkzeug, requirements_python_dotenv [INFERRED 0.85]
- **ATO Incident Creation and Investigation Flow** — templates_simulator_incidentalert, templates_incidents_incidentlist, templates_incident_detail_incidentinfocard, templates_incident_detail_submitaction, templates_incident_detail_submitstatuschange [INFERRED 0.95]
- **Shared Login Risk Event Presentation** — templates_monitor_livelogtable, templates_monitor_fetchlatest, templates_simulator_updategauge, templates_simulator_updatedecision, templates_incident_detail_incidentinfocard [INFERRED 0.85]
- **ML Model Security Evaluation View** — templates_models_modelmetricscomparisontable, templates_models_confusionmatrix, templates_models_securitymetricsinterpretation, templates_models_metricsbarchart, templates_models_recallpriorityprinciple [EXTRACTED 1.00]
- **Interactive Risk Threshold Controls** — templates_policy_thresholdconfigform, templates_policy_riskzonevisualizer, templates_policy_updatezonebar, templates_policy_threezoneriskmodel [EXTRACTED 1.00]
- **User Management CRUD & Validation Flow** — templates_settings_userlisttable, templates_settings_addusermodal, templates_settings_editusermodal, templates_settings_openeditmodal, templates_settings_passwordmatchvalidator [EXTRACTED 1.00]

## Communities (13 total, 3 thin omitted)

### Community 0 - "Monitor & Risk Simulator UI"
Cohesion: 0.12
Nodes (24): Monitor AI Decision Mapping (allow/challenge_mfa/block), /api/monitor/export Endpoint, /api/monitor/latest Endpoint, fetchLatest, Monitor Filter and Export Form, Live Login Monitor Page, LiveLogTable, Live Preview Strip (+16 more)

### Community 1 - "Dashboard & Setup Docs"
Cohesion: 0.14
Nodes (22): AI-SecurAuth System, Default RBAC User Accounts & Bcrypt Hashing, XAMPP MySQL & ai_securauth Database Setup, Python Virtual Environment & Dependency Installation, Flask 3.0.0 Dependency, Python Package Requirements Manifest, ML & Data Stack (scikit-learn 1.3.1, numpy 1.26.0, pandas 2.1.1), PyMySQL 1.1.0 & Cryptography 42.0.5 Dependencies (+14 more)

### Community 2 - "Pinterest Design & Login UI"
Cohesion: 0.25
Nodes (15): Pinterest Button Component Specs, Pin Card, Modal Card & Navigation Chrome Specs, Pinterest Color Token Palette, Text Input, Search Bar & Filter Chip Specs, Design System Linting & Iteration Guide, 8px Spacing Scale & Masonry Pin Grid, Pinterest Design System, Responsive Breakpoints & WCAG AA Touch Targets (+7 more)

### Community 3 - "Flask Routes & DB Query"
Cohesion: 0.33
Nodes (15): add_rule(), api_latest_logs(), api_simulate(), audit(), dashboard(), export_logs(), incident_detail(), login_required() (+7 more)

### Community 4 - "Incident Investigation Views"
Cohesion: 0.23
Nodes (15): Incident Action & Status Card, Action History Timeline Card, POST /incidents/<id>/action Endpoint, POST /incidents/<id>/status Endpoint, Incident Detail Page, Incident Info Card, Incident Remediation Actions (revoke_session, force_reset_password, lock_account, unlock_account, add_note), Incident Detail Status Taxonomy (open/in_progress/resolved/closed) (+7 more)

### Community 5 - "ML Models & Risk Zones"
Cohesion: 0.27
Nodes (9): Confusion Matrix, Metrics Bar Chart (metricsChart), Model Management Page, Model Metrics Comparison Table, Model Switch Form, Security Metrics Interpretation Card, Three-Zone Risk Bar (zoneBar), Threshold Configuration Form (thresholdForm) (+1 more)

### Community 6 - "Policy Rules & IP Reputation"
Cohesion: 0.25
Nodes (11): Adaptive Policy & Rule Engine Page, Add Heuristic Rule Modal (addRuleModal), Heuristic Rules Table, Rule Delete Fetch Handler, Rule Toggle Fetch Handler, toggleScoreDelta, Add Reputation Entry Form, Reputation Blacklist Card (+3 more)

### Community 8 - "RBAC Settings & Audit UI"
Cohesion: 0.27
Nodes (10): Audit Action Badge Classification, Audit Log Table, Audit Trail Page, Add User Modal (modalTambahUser), Edit User Modal (modalEditUser), openEditModal, Password Confirmation Validator, Dashboard RBAC Roles (+2 more)

### Community 9 - "Admin RBAC Mutator Endpoints"
Cohesion: 0.29
Nodes (7): add_reputation(), delete_rule(), role_required(), settings(), toggle_rule(), toggle_user(), update_thresholds()

### Community 10 - "Auth, Audit & Incident APIs"
Cohesion: 0.29
Nodes (7): add_user(), delete_reputation(), incident_action(), log_audit(), login(), logout(), update_incident_status()

## Ambiguous Edges - Review These
- `Base Jinja2 Layout Template` → `Decision Distribution Chart Initializer`  [AMBIGUOUS]
  templates/dashboard.html · relation: references
- `Incident List Status Taxonomy (all/open/investigating/resolved/false_positive)` → `Incident Detail Status Taxonomy (open/in_progress/resolved/closed)`  [AMBIGUOUS]
  templates/incidents.html · relation: shares_data_with

## Knowledge Gaps
- **19 isolated node(s):** `Design System Linting & Iteration Guide`, `togglePwd`, `Top Attack Countries Threat Intel Table`, `updateTimestamp`, `tick` (+14 more)
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 28 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **3 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `LiveLogTable` connect `Monitor & Risk Simulator UI` to `Incident Investigation Views`?**
  _High betweenness centrality (0.024) - this node is a cross-community bridge._
- **What connects `Design System Linting & Iteration Guide`, `togglePwd`, `Top Attack Countries Threat Intel Table` to the rest of the system?**
  _19 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `Monitor & Risk Simulator UI` be split into smaller, more focused modules?**
  _Cohesion score 0.12318840579710146 - nodes in this community are weakly interconnected._
- **Why does `POST Login Form (Username, Password, Submit)` connect `Pinterest Design & Login UI` to `Dashboard & Setup Docs`?**
  _High betweenness centrality (0.020) - this node is a cross-community bridge._
- **Should `Dashboard & Setup Docs` be split into smaller, more focused modules?**
  _Cohesion score 0.1383399209486166 - nodes in this community are weakly interconnected._

### Low-confidence Hints
_AMBIGUOUS edges — the extractor was unsure. Verify before acting on these._

- **What is the exact relationship between `Base Jinja2 Layout Template` and `Decision Distribution Chart Initializer`?**
  _Edge tagged AMBIGUOUS (relation: references) - confidence is low._
- **What is the exact relationship between `Incident List Status Taxonomy (all/open/investigating/resolved/false_positive)` and `Incident Detail Status Taxonomy (open/in_progress/resolved/closed)`?**
  _Edge tagged AMBIGUOUS (relation: shares_data_with) - confidence is low._