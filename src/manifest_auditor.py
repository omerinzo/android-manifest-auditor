# -*- coding: utf-8 -*-

import os
import sys
import json
import argparse
import xml.etree.ElementTree as ET
from database import ANDROID_PERMISSIONS, MANIFEST_ATTRIBUTE_RISKS

# Android Namespace URI
NS_ANDROID = "http://schemas.android.com/apk/res/android"
NS_PREFIX = f"{{{NS_ANDROID}}}"

class ManifestAuditor:
    def __init__(self, manifest_path):
        self.manifest_path = manifest_path
        self.tree = None
        self.root = None
        self.package_name = "Unknown"
        self.version_name = "Unknown"
        self.version_code = "Unknown"
        self.min_sdk = "Unknown"
        self.target_sdk = "Unknown"
        
        # Results structures
        self.declared_permissions = []
        self.insecure_attributes = []
        self.exported_components = {
            "activity": [],
            "service": [],
            "receiver": [],
            "provider": []
        }
        self.deep_links = []
        
        # Risk levels
        self.findings = {
            "critical": [],
            "high": [],
            "medium": [],
            "low": []
        }
        
        self.risk_score = 0

    def parse(self):
        try:
            # Register namespaces to handle prefixes properly
            ET.register_namespace("android", NS_ANDROID)
            self.tree = ET.parse(self.manifest_path)
            self.root = self.tree.getroot()
            
            # Extract basic package metadata
            self.package_name = self.root.attrib.get("package", "Unknown")
            self.version_name = self.root.attrib.get(f"{NS_PREFIX}versionName", "1.0")
            self.version_code = self.root.attrib.get(f"{NS_PREFIX}versionCode", "1")
            
            # Extract SDK versions
            uses_sdk = self.root.find("uses-sdk")
            if uses_sdk is not None:
                self.min_sdk = uses_sdk.attrib.get(f"{NS_PREFIX}minSdkVersion", "Unknown")
                self.target_sdk = uses_sdk.attrib.get(f"{NS_PREFIX}targetSdkVersion", "Unknown")
                
            self._audit_permissions()
            self._audit_attributes()
            self._audit_components()
            self._calculate_risk()
            return True
        except Exception as e:
            print(f"[-] Error parsing AndroidManifest.xml: {str(e)}", file=sys.stderr)
            return False

    def _audit_permissions(self):
        # Find all uses-permission elements
        for perm in self.root.findall("uses-permission"):
            name = perm.attrib.get(f"{NS_PREFIX}name")
            if not name:
                continue
                
            # Lookup in database
            db_info = ANDROID_PERMISSIONS.get(name)
            if db_info:
                perm_data = {
                    "name": name,
                    "level": db_info["level"],
                    "risk_score": db_info["risk_score"],
                    "category": db_info["category"],
                    "desc_en": db_info["desc_en"],
                    "desc_tr": db_info["desc_tr"]
                }
            else:
                # Unknown permissions default to Low/Medium default score
                perm_data = {
                    "name": name,
                    "level": "Unknown",
                    "risk_score": 2,
                    "category": "Custom/Unknown",
                    "desc_en": "Custom or undocumented application permission.",
                    "desc_tr": "Özel veya belgelendirilmemiş uygulama izni."
                }
            self.declared_permissions.append(perm_data)
            
            # Map permission to findings by risk score
            if perm_data["risk_score"] >= 8:
                self.findings["high"].append({
                    "title": f"Dangerous Permission: {name.split('.')[-1]}",
                    "desc": f"The app requests a highly sensitive permission: {name}.\nTR: Uygulama yüksek derecede hassas bir izin istiyor: {name}.",
                    "details": perm_data,
                    "remediation": "Check if this permission is strictly necessary. Minimize usage."
                })
            elif perm_data["risk_score"] >= 5:
                self.findings["medium"].append({
                    "title": f"Moderate Permission: {name.split('.')[-1]}",
                    "desc": f"The app requests access to: {name}.\nTR: Uygulama erişim izni istiyor: {name}.",
                    "details": perm_data,
                    "remediation": "Limit access. Review if background operations can be avoided."
                })
            else:
                self.findings["low"].append({
                    "title": f"Normal Permission: {name.split('.')[-1]}",
                    "desc": f"The app requests: {name}.\nTR: Uygulama izin istiyor: {name}.",
                    "details": perm_data,
                    "remediation": "Normal permission. No action required."
                })

    def _audit_attributes(self):
        application = self.root.find("application")
        if application is None:
            return
            
        for attr_name, rule in MANIFEST_ATTRIBUTE_RISKS.items():
            clean_name = attr_name.split(":")[-1]
            ns_attr = f"{NS_PREFIX}{clean_name}"
            val = application.attrib.get(ns_attr)
            
            if val == rule["value_flag"]:
                flag_data = {
                    "attribute": attr_name,
                    "value": val,
                    "risk_score": rule["risk_score"],
                    "category": rule["category"],
                    "desc_en": rule["desc_en"],
                    "desc_tr": rule["desc_tr"]
                }
                self.insecure_attributes.append(flag_data)
                
                # debuggable is Critical risk
                if attr_name == "android:debuggable":
                    self.findings["critical"].append({
                        "title": f"Security Flag: {attr_name}",
                        "desc": rule["desc_en"] + f"\nTR: " + rule["desc_tr"],
                        "details": flag_data,
                        "remediation": "Set android:debuggable='false' in your production manifest build."
                    })
                elif rule["risk_score"] >= 6:
                    self.findings["high"].append({
                        "title": f"Insecure Attribute: {attr_name}",
                        "desc": rule["desc_en"] + f"\nTR: " + rule["desc_tr"],
                        "details": flag_data,
                        "remediation": f"Verify if {attr_name} can be set to safe default or overridden via Network Security Config."
                    })
                else:
                    self.findings["medium"].append({
                        "title": f"Configuration Issue: {attr_name}",
                        "desc": rule["desc_en"] + f"\nTR: " + rule["desc_tr"],
                        "details": flag_data,
                        "remediation": f"Evaluate data safety risks associated with {attr_name}."
                    })

    def _audit_components(self):
        application = self.root.find("application")
        if application is None:
            return
            
        comp_types = {
            "activity": "activity",
            "service": "service",
            "receiver": "receiver",
            "provider": "provider"
        }
        
        for element_name, comp_type in comp_types.items():
            for comp in application.findall(element_name):
                name = comp.attrib.get(f"{NS_PREFIX}name", "Unnamed")
                exported_attr = comp.attrib.get(f"{NS_PREFIX}exported")
                permission = comp.attrib.get(f"{NS_PREFIX}permission")
                
                has_intent_filter = comp.find("intent-filter") is not None
                
                # Determine if exported
                is_exported = False
                if exported_attr == "true":
                    is_exported = True
                elif exported_attr == "false":
                    is_exported = False
                else:
                    # If exported is omitted, it's implicitly true if there's an intent filter
                    if has_intent_filter:
                        is_exported = True
                        
                comp_data = {
                    "name": name,
                    "type": comp_type,
                    "exported": is_exported,
                    "permission": permission,
                    "implicit_export": exported_attr is None and has_intent_filter
                }
                
                if is_exported:
                    self.exported_components[comp_type].append(comp_data)
                    
                    # Check if the exported component is protected by a permission
                    if not permission:
                        self.findings["high"].append({
                            "title": f"Unprotected Exported {comp_type.capitalize()}",
                            "desc": f"The component {name} is exported to other apps but has no permission protection.\nTR: {name} bileşeni dışa aktarılmış ancak herhangi bir izin koruması bulunmuyor.",
                            "details": comp_data,
                            "remediation": f"Set android:exported='false' if other apps do not need to call it. Otherwise, add android:permission attribute."
                        })
                    else:
                        self.findings["medium"].append({
                            "title": f"Exported {comp_type.capitalize()} with Permission",
                            "desc": f"The component {name} is exported and requires permission '{permission}' to access.\nTR: {name} bileşeni dışa aktarılmış ve erişim için '{permission}' izni gerektiriyor.",
                            "details": comp_data,
                            "remediation": "Ensure this permission has a Signature or System level to block third-party access."
                        })
                        
                # Extract Deep Links (from Activities)
                if comp_type == "activity":
                    for it_filter in comp.findall("intent-filter"):
                        is_browsable = False
                        is_view = False
                        
                        # Look for VIEW action
                        for action in it_filter.findall("action"):
                            if action.attrib.get(f"{NS_PREFIX}name") == "android.intent.action.VIEW":
                                is_view = True
                                
                        # Look for BROWSABLE category
                        for cat in it_filter.findall("category"):
                            if cat.attrib.get(f"{NS_PREFIX}name") in ["android.intent.category.BROWSABLE", "android.intent.category.DEFAULT"]:
                                is_browsable = True
                                
                        if is_view and is_browsable:
                            # Parse data fields
                            schemes = [d.attrib.get(f"{NS_PREFIX}scheme") for d in it_filter.findall("data") if d.attrib.get(f"{NS_PREFIX}scheme")]
                            hosts = [d.attrib.get(f"{NS_PREFIX}host") for d in it_filter.findall("data") if d.attrib.get(f"{NS_PREFIX}host")]
                            
                            for scheme in schemes:
                                link_data = {
                                    "activity": name,
                                    "scheme": scheme,
                                    "host": hosts[0] if hosts else "*",
                                    "raw_filter": ET.tostring(it_filter, encoding="utf-8").decode("utf-8").strip()
                                }
                                self.deep_links.append(link_data)
                                
                                # Add deep link audit findings
                                if scheme in ["http", "https"]:
                                    self.findings["medium"].append({
                                        "title": f"Web Deep Link Handler: {scheme}://{link_data['host']}",
                                        "desc": f"Activity {name} handles web deep links which can trigger app functions via links.",
                                        "details": link_data,
                                        "remediation": "Validate all incoming intent data parameters before processing. Implement App Links."
                                    })
                                else:
                                    self.findings["low"].append({
                                        "title": f"Custom Scheme Deep Link: {scheme}://",
                                        "desc": f"Activity {name} handles custom URI scheme: {scheme}://.",
                                        "details": link_data,
                                        "remediation": "Ensure no sensitive actions (like transactions) are triggered directly from URL parameters without authentication."
                                    })

    def _calculate_risk(self):
        # Weights:
        # 1. Permissions (Max 45 points)
        # 2. Insecure Attributes (Max 25 points)
        # 3. Unprotected Exported Components (Max 30 points)
        
        # 1. Permission scoring
        perm_score = 0
        for p in self.declared_permissions:
            perm_score += p["risk_score"]
        perm_contrib = min(45, int(perm_score * 1.5))
        
        # 2. Attributes scoring
        attr_score = 0
        for a in self.insecure_attributes:
            attr_score += a["risk_score"]
        attr_contrib = min(25, int(attr_score * 1.5))
        
        # 3. Components scoring
        unprotected_count = 0
        for comp_type, list_comp in self.exported_components.items():
            for c in list_comp:
                if not c["permission"]:
                    unprotected_count += 1
        comp_contrib = min(30, unprotected_count * 7)
        
        self.risk_score = min(100, perm_contrib + attr_contrib + comp_contrib)

    def get_summary(self):
        return {
            "package_name": self.package_name,
            "version_name": self.version_name,
            "version_code": self.version_code,
            "min_sdk": self.min_sdk,
            "target_sdk": self.target_sdk,
            "risk_score": self.risk_score,
            "findings_counts": {
                "critical": len(self.findings["critical"]),
                "high": len(self.findings["high"]),
                "medium": len(self.findings["medium"]),
                "low": len(self.findings["low"])
            },
            "declared_permissions_count": len(self.declared_permissions),
            "insecure_attributes_count": len(self.insecure_attributes),
            "exported_components_counts": {
                "activity": len(self.exported_components["activity"]),
                "service": len(self.exported_components["service"]),
                "receiver": len(self.exported_components["receiver"]),
                "provider": len(self.exported_components["provider"]),
                "total": sum(len(x) for x in self.exported_components.values())
            },
            "deep_links_count": len(self.deep_links)
        }

    def generate_json_report(self, output_path):
        report_data = {
            "summary": self.get_summary(),
            "permissions": self.declared_permissions,
            "insecure_attributes": self.insecure_attributes,
            "exported_components": self.exported_components,
            "deep_links": self.deep_links,
            "all_findings": self.findings
        }
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(report_data, f, indent=4, ensure_ascii=False)

    def generate_markdown_report(self, output_path):
        summary = self.get_summary()
        
        md_content = f"""# APK / Binary Analiz Raporu — Ömer Yiğit Sürücü

## Hedef Bilgisi / Target Info
- Paket / Package: `{summary["package_name"]}`
- Versiyon / Version: `{summary["version_name"]}` (Code: `{summary["version_code"]}`)
- Min SDK / Target SDK: `{summary["min_sdk"]}` / `{summary["target_sdk"]}`

## Risk Skoru / Risk Score: {summary["risk_score"]}/100

## Bulgular / Findings
"""

        # Critical findings
        for f in self.findings["critical"]:
            md_content += f"""
### [Kritik] {f["title"]}
- Konu / Area: `{f["details"].get("attribute", "Component")}`
- Risk: {f["desc"]}
- Öneri / Remediation: {f["remediation"]}
"""

        # High findings
        for f in self.findings["high"]:
            md_content += f"""
### [Yüksek] {f["title"]}
- Konu / Area: `{f["details"].get("name", "Attribute")}`
- Risk: {f["desc"]}
- Öneri / Remediation: {f["remediation"]}
"""

        # Medium findings
        for f in self.findings["medium"]:
            md_content += f"""
### [Orta] {f["title"]}
- Konu / Area: `{f["details"].get("name", "Attribute")}`
- Risk: {f["desc"]}
- Öneri / Remediation: {f["remediation"]}
"""

        # Low findings
        for f in self.findings["low"]:
            md_content += f"""
### [Düşük] {f["title"]}
- Konu / Area: `{f["details"].get("name", "Attribute")}`
- Risk: {f["desc"]}
- Öneri / Remediation: {f["remediation"]}
"""

        md_content += f"""
## Özet / Summary
| Seviye | Sayı |
|--------|------|
| Kritik | {summary["findings_counts"]["critical"]} |
| Yüksek | {summary["findings_counts"]["high"]} |
| Orta | {summary["findings_counts"]["medium"]} |
| Düşük | {summary["findings_counts"]["low"]} |

---

## Detaylı İstatistikler / Detailed Stats
- Toplam İzin Sayısı / Declared Permissions: {summary["declared_permissions_count"]}
- Güvensiz Yapılandırma Sayısı / Insecure Attributes: {summary["insecure_attributes_count"]}
- Dışa Aktarılan Bileşen Sayısı / Exported Components: {summary["exported_components_counts"]["total"]}
  - Aktiviteler / Activities: {summary["exported_components_counts"]["activity"]}
  - Servisler / Services: {summary["exported_components_counts"]["service"]}
  - Alıcılar / Receivers: {summary["exported_components_counts"]["receiver"]}
  - Sağlayıcılar / Providers: {summary["exported_components_counts"]["provider"]}
- Tespit Edilen Deep Link Sayısı / Deep Links: {summary["deep_links_count"]}
"""
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(md_content)

    def generate_html_report(self, output_path):
        summary = self.get_summary()
        
        # Color mapping depending on risk score
        if summary["risk_score"] >= 75:
            score_color = "#ef4444" # Red
            score_bg = "rgba(239, 68, 68, 0.1)"
        elif summary["risk_score"] >= 40:
            score_color = "#f59e0b" # Orange
            score_bg = "rgba(245, 158, 11, 0.1)"
        else:
            score_color = "#10b981" # Green
            score_bg = "rgba(16, 185, 129, 0.1)"

        html_content = f"""<!DOCTYPE html>
<html lang="tr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>AndroidManifest Security Audit Report</title>
    <link href="https://fonts.googleapis.com/css2?family=Outfit:wght@300;400;600;700&display=swap" rel="stylesheet">
    <style>
        :root {{
            --bg-color: #0f172a;
            --card-bg: #1e293b;
            --text-main: #f8fafc;
            --text-muted: #94a3b8;
            --accent: #6366f1;
            --risk-color: {score_color};
            --risk-bg: {score_bg};
            --border: #334155;
            
            --critical: #f43f5e;
            --high: #f97316;
            --medium: #eab308;
            --low: #3b82f6;
        }}

        * {{
            box-sizing: border-box;
            margin: 0;
            padding: 0;
        }}

        body {{
            font-family: 'Outfit', sans-serif;
            background-color: var(--bg-color);
            color: var(--text-main);
            line-height: 1.6;
            padding: 2rem;
        }}

        .container {{
            max-width: 1200px;
            margin: 0 auto;
        }}

        header {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            border-bottom: 1px solid var(--border);
            padding-bottom: 1.5rem;
            margin-bottom: 2rem;
        }}

        header h1 {{
            font-size: 2rem;
            font-weight: 700;
            background: linear-gradient(to right, #818cf8, #c084fc);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
        }}

        .student-info {{
            font-size: 0.9rem;
            color: var(--text-muted);
            text-align: right;
        }}

        .dashboard-grid {{
            display: grid;
            grid-template-columns: 1fr 2fr;
            gap: 2rem;
            margin-bottom: 2rem;
        }}

        .card {{
            background-color: var(--card-bg);
            border: 1px solid var(--border);
            border-radius: 1rem;
            padding: 1.5rem;
            box-shadow: 0 4px 6px -1px rgb(0 0 0 / 0.1), 0 2px 4px -2px rgb(0 0 0 / 0.1);
        }}

        .risk-gauge-card {{
            display: flex;
            flex-direction: column;
            align-items: center;
            justify-content: center;
            text-align: center;
        }}

        .risk-gauge {{
            position: relative;
            width: 180px;
            height: 180px;
            display: flex;
            align-items: center;
            justify-content: center;
            border-radius: 50%;
            background: var(--risk-bg);
            border: 8px solid var(--border);
            margin: 1rem 0;
        }}

        .risk-value {{
            font-size: 3rem;
            font-weight: 700;
            color: var(--risk-color);
        }}

        .risk-label {{
            font-weight: 600;
            text-transform: uppercase;
            font-size: 1.1rem;
            color: var(--risk-color);
        }}

        .stats-grid {{
            display: grid;
            grid-template-columns: repeat(2, 1fr);
            gap: 1rem;
        }}

        .stat-box {{
            background-color: rgba(255, 255, 255, 0.02);
            border: 1px solid var(--border);
            border-radius: 0.5rem;
            padding: 1rem;
            text-align: center;
        }}

        .stat-val {{
            font-size: 1.8rem;
            font-weight: 700;
            color: var(--accent);
        }}

        .stat-label {{
            font-size: 0.85rem;
            color: var(--text-muted);
            margin-top: 0.25rem;
        }}

        .meta-table {{
            width: 100%;
            border-collapse: collapse;
            margin-top: 1rem;
        }}

        .meta-table td {{
            padding: 0.6rem 0;
            border-bottom: 1px solid rgba(255, 255, 255, 0.05);
        }}

        .meta-table td:first-child {{
            font-weight: 600;
            color: var(--text-muted);
        }}

        .meta-table td:last-child {{
            text-align: right;
            font-family: monospace;
        }}

        .findings-section {{
            margin-top: 2rem;
        }}

        .section-title {{
            font-size: 1.5rem;
            font-weight: 600;
            margin-bottom: 1rem;
            display: flex;
            align-items: center;
            gap: 0.5rem;
        }}

        .badge {{
            padding: 0.2rem 0.6rem;
            border-radius: 9999px;
            font-size: 0.75rem;
            font-weight: 700;
            text-transform: uppercase;
        }}

        .badge-critical {{ background-color: rgba(244, 63, 94, 0.1); color: var(--critical); border: 1px solid var(--critical); }}
        .badge-high {{ background-color: rgba(249, 115, 22, 0.1); color: var(--high); border: 1px solid var(--high); }}
        .badge-medium {{ background-color: rgba(234, 179, 8, 0.1); color: var(--medium); border: 1px solid var(--medium); }}
        .badge-low {{ background-color: rgba(59, 130, 246, 0.1); color: var(--low); border: 1px solid var(--low); }}

        .finding-card {{
            background: #1e293b;
            border: 1px solid var(--border);
            border-left: 6px solid var(--border);
            border-radius: 0.5rem;
            padding: 1.2rem;
            margin-bottom: 1rem;
            transition: transform 0.2s ease;
        }}

        .finding-card:hover {{
            transform: translateY(-2px);
        }}

        .finding-card.critical {{ border-left-color: var(--critical); }}
        .finding-card.high {{ border-left-color: var(--high); }}
        .finding-card.medium {{ border-left-color: var(--medium); }}
        .finding-card.low {{ border-left-color: var(--low); }}

        .finding-header {{
            display: flex;
            justify-content: space-between;
            align-items: flex-start;
            margin-bottom: 0.5rem;
        }}

        .finding-title {{
            font-size: 1.1rem;
            font-weight: 600;
        }}

        .finding-desc {{
            color: var(--text-muted);
            font-size: 0.95rem;
            margin-bottom: 0.75rem;
            white-space: pre-line;
        }}

        .finding-remediation {{
            background-color: rgba(99, 102, 241, 0.05);
            border: 1px dashed rgba(99, 102, 241, 0.3);
            border-radius: 0.4rem;
            padding: 0.8rem;
            font-size: 0.9rem;
        }}

        .finding-remediation strong {{
            color: #a5b4fc;
        }}
    </style>
</head>
<body>
    <div class="container">
        <header>
            <div>
                <h1>AndroidManifest Security Report</h1>
                <p style="color: var(--text-muted)">BGT210 Reverse Engineering Final Project</p>
            </div>
            <div class="student-info">
                <p><strong>Öğrenci:</strong> Ömer Yiğit Sürücü</p>
                <p><strong>No:</strong> 2420191034</p>
                <p><strong>Danışman:</strong> Keyvan Arasteh</p>
            </div>
        </header>

        <div class="dashboard-grid">
            <div class="card risk-gauge-card">
                <h3>Güvenlik Risk Skoru</h3>
                <div class="risk-gauge">
                    <span class="risk-value">{summary["risk_score"]}</span>
                </div>
                <div class="risk-label">
                    { "CRITICAL" if summary["risk_score"] >= 75 else "MEDIUM RISK" if summary["risk_score"] >= 40 else "LOW RISK" }
                </div>
            </div>

            <div class="card">
                <h3>Uygulama Bilgileri</h3>
                <table class="meta-table">
                    <tr>
                        <td>Paket Adı</td>
                        <td>{summary["package_name"]}</td>
                    </tr>
                    <tr>
                        <td>Uygulama Versiyonu</td>
                        <td>{summary["version_name"]} (Kod: {summary["version_code"]})</td>
                    </tr>
                    <tr>
                        <td>Minimum SDK / Hedef SDK</td>
                        <td>{summary["min_sdk"]} / {summary["target_sdk"]}</td>
                    </tr>
                </table>
                <br>
                <div class="stats-grid">
                    <div class="stat-box">
                        <div class="stat-val">{summary["declared_permissions_count"]}</div>
                        <div class="stat-label">Toplam İzin</div>
                    </div>
                    <div class="stat-box">
                        <div class="stat-val">{summary["exported_components_counts"]["total"]}</div>
                        <div class="stat-label">Dışa Açık Bileşen</div>
                    </div>
                </div>
            </div>
        </div>

        <div class="findings-section">
            <div class="section-title">
                <h2>Analiz Bulguları ({sum(summary["findings_counts"].values())})</h2>
            </div>
        """

        # Generate criticals
        for f in self.findings["critical"]:
            html_content += f"""
            <div class="finding-card critical">
                <div class="finding-header">
                    <span class="finding-title">{f["title"]}</span>
                    <span class="badge badge-critical">KRİTİK</span>
                </div>
                <div class="finding-desc">{f["desc"]}</div>
                <div class="finding-remediation">
                    <strong>Öneri:</strong> {f["remediation"]}
                </div>
            </div>
            """

        # Generate highs
        for f in self.findings["high"]:
            html_content += f"""
            <div class="finding-card high">
                <div class="finding-header">
                    <span class="finding-title">{f["title"]}</span>
                    <span class="badge badge-high">YÜKSEK</span>
                </div>
                <div class="finding-desc">{f["desc"]}</div>
                <div class="finding-remediation">
                    <strong>Öneri:</strong> {f["remediation"]}
                </div>
            </div>
            """

        # Generate mediums
        for f in self.findings["medium"]:
            html_content += f"""
            <div class="finding-card medium">
                <div class="finding-header">
                    <span class="finding-title">{f["title"]}</span>
                    <span class="badge badge-medium">ORTA</span>
                </div>
                <div class="finding-desc">{f["desc"]}</div>
                <div class="finding-remediation">
                    <strong>Öneri:</strong> {f["remediation"]}
                </div>
            </div>
            """

        # Generate lows
        for f in self.findings["low"]:
            html_content += f"""
            <div class="finding-card low">
                <div class="finding-header">
                    <span class="finding-title">{f["title"]}</span>
                    <span class="badge badge-low">DÜŞÜK</span>
                </div>
                <div class="finding-desc">{f["desc"]}</div>
                <div class="finding-remediation">
                    <strong>Öneri:</strong> {f["remediation"]}
                </div>
            </div>
            """

        html_content += """
        </div>
    </div>
</body>
</html>
        """
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(html_content)

def main():
    parser = argparse.ArgumentParser(description="AndroidManifest.xml Security Auditor")
    parser.add_argument("--manifest", required=True, help="Path to the AndroidManifest.xml file to audit")
    parser.add_argument("--output", required=True, help="Base path for the output reports (extensions .json, .md, .html will be appended)")
    args = parser.parse_args()
    
    if not os.path.exists(args.manifest):
        print(f"[-] Input file not found: {args.manifest}", file=sys.stderr)
        sys.exit(1)
        
    # Ensure output directory exists
    out_dir = os.path.dirname(args.output)
    if out_dir and not os.path.exists(out_dir):
        os.makedirs(out_dir, exist_ok=True)
        
    auditor = ManifestAuditor(args.manifest)
    print(f"[*] Auditing {args.manifest}...")
    if auditor.parse():
        summary = auditor.get_summary()
        print(f"[+] Audit complete!")
        print(f"    Package: {summary['package_name']}")
        print(f"    Risk Score: {summary['risk_score']}/100")
        print(f"    Findings: Critical({summary['findings_counts']['critical']}) High({summary['findings_counts']['high']}) Medium({summary['findings_counts']['medium']}) Low({summary['findings_counts']['low']})")
        
        auditor.generate_json_report(args.output + ".json")
        auditor.generate_markdown_report(args.output + ".md")
        auditor.generate_html_report(args.output + ".html")
        print(f"[+] Reports successfully written to {args.output}.[json|md|html]")
    else:
        print("[-] Audit failed.", file=sys.stderr)
        sys.exit(2)

if __name__ == "__main__":
    main()
