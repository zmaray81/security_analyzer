#!/usr/bin/env python3
"""
Advanced Login Security Analyzer v9.0 by Zmaray
Actually analyzes JavaScript for encryption and security patterns
"""

import requests
import re
import json
import base64
import hashlib
import argparse
from urllib.parse import urlparse
from dataclasses import dataclass, field
from typing import List, Dict, Optional
from datetime import datetime
from bs4 import BeautifulSoup

requests.packages.urllib3.disable_warnings()

# OpenBullet/SilverBullet functions reference
OB_FUNCTIONS = [
    "Base64Encode", "Base64Decode", "Hash", "HMAC", "CurrentDate", 
    "CurrentTime", "GetTimestamp", "URLEncode", "URLDecode", "HTMLEntityEncode",
    "HTMLEntityDecode", "CurrentUnixTime", "UnixTimeToDate", "RandomNum",
    "RandomString", "EvaluateMathString", "AESEncrypt", "AESDecrypt",
    "RSAEncrypt", "RSAPKCS1PAD2", "PBKDF2PKCS5", "GenerateGUID",
    "GenerateBytes", "SCrypt", "BCrypt", "Delay", "CharAt", "Split",
    "Substring", "ReverseString", "Trim", "GetRandomUA", "Nt1m"
]

@dataclass
class EncryptionPattern:
    name: str
    pattern: str
    description: str
    ob_function: str
    parameters: Dict[str, str]
    detection_score: int = 0
    confidence: str = "low"

@dataclass
class SecurityFinding:
    type: str  # encryption, token, captcha, waf, etc.
    name: str
    description: str
    detection_method: str
    confidence: str
    ob_recommendation: str
    example_code: str
    found_in: str = ""  # js, html, headers, response

@dataclass
class AnalysisResult:
    url: str
    timestamp: str
    security_findings: List[SecurityFinding]
    encryption_methods: List[Dict]
    required_functions: List[str]
    risk_level: str
    summary: str
    recommendations: List[str]

class SecurityAnalyzer:
    def __init__(self, url: str, proxy: Optional[str] = None):
        self.url = url.strip()
        self.parsed = urlparse(self.url)
        self.session = requests.Session()
        self.session.verify = False
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
            'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
            'Accept-Language': 'en-US,en;q=0.5',
        })
        
        if proxy:
            self.session.proxies = {'http': proxy, 'https': proxy}
            
        self.base_url = f"{self.parsed.scheme}://{self.parsed.netloc}"
        self.page_content = ""
        self.js_content = ""
        self.findings = []
        
        # Define encryption patterns to look for
        self.encryption_patterns = [
            EncryptionPattern(
                name="Base64 Encoding",
                pattern=r'btoa\s*\(|Base64\.(?:encode|decode)|atob\s*\(',
                description="Base64 encoding/decoding detected",
                ob_function="Base64Encode",
                parameters={"INPUT": "<PASS>"},
                detection_score=10
            ),
            EncryptionPattern(
                name="AES Encryption",
                pattern=r'CryptoJS\.AES\.(?:encrypt|decrypt)|aes\s*\.(?:encrypt|decrypt)',
                description="AES encryption using CryptoJS or similar library",
                ob_function="AESEncrypt",
                parameters={
                    "INPUT": "<PASS>", 
                    "KEY": "EXTRACT_FROM_JS",
                    "IV": "EXTRACT_FROM_JS"
                },
                detection_score=20
            ),
            EncryptionPattern(
                name="RSA Encryption",
                pattern=r'RSA\.(?:encrypt|decrypt)|JSEncrypt|encryptRSA',
                description="RSA public key encryption",
                ob_function="RSAEncrypt",
                parameters={
                    "INPUT": "<PASS>",
                    "PUBLIC_KEY": "EXTRACT_FROM_PAGE"
                },
                detection_score=25
            ),
            EncryptionPattern(
                name="MD5 Hashing",
                pattern=r'md5\s*\(|CryptoJS\.MD5',
                description="MD5 hash function",
                ob_function="Hash",
                parameters={
                    "INPUT": "<PASS>",
                    "ALGORITHM": "MD5"
                },
                detection_score=15
            ),
            EncryptionPattern(
                name="SHA Hashing",
                pattern=r'sha(?:1|256|512)\s*\(|CryptoJS\.SHA',
                description="SHA family hash functions",
                ob_function="Hash",
                parameters={
                    "INPUT": "<PASS>",
                    "ALGORITHM": "SHA256"  # Default, can be changed
                },
                detection_score=15
            ),
            EncryptionPattern(
                name="HMAC",
                pattern=r'HMAC\s*\(|CryptoJS\.Hmac',
                description="Hash-based Message Authentication Code",
                ob_function="HMAC",
                parameters={
                    "INPUT": "<PASS>",
                    "KEY": "EXTRACT_FROM_JS",
                    "ALGORITHM": "SHA256"
                },
                detection_score=20
            ),
            EncryptionPattern(
                name="PBKDF2",
                pattern=r'PBKDF2|pbkdf2',
                description="Password-Based Key Derivation Function 2",
                ob_function="PBKDF2PKCS5",
                parameters={
                    "INPUT": "<PASS>",
                    "SALT": "EXTRACT_FROM_JS",
                    "ITERATIONS": "1000"
                },
                detection_score=25
            ),
            EncryptionPattern(
                name="BCrypt/SCrypt",
                pattern=r'bcrypt|scrypt',
                description="Modern password hashing algorithms",
                ob_function="BCrypt",  # or SCrypt
                parameters={
                    "INPUT": "<PASS>",
                    "COST": "10"
                },
                detection_score=30
            ),
        ]
        
        # Token generation patterns
        self.token_patterns = [
            {
                "name": "Timestamp Token",
                "pattern": r'Date\.now\s*\(|new\s+Date\s*\(\)\.getTime\s*\(|timestamp',
                "function": "GetTimestamp",
                "description": "Token based on current timestamp"
            },
            {
                "name": "Random Token",
                "pattern": r'Math\.random\s*\(|randomString|crypto\.getRandomValues',
                "function": "RandomString",
                "description": "Randomly generated token"
            },
            {
                "name": "UUID/GUID",
                "pattern": r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}',
                "function": "GenerateGUID",
                "description": "UUID/GUID token"
            },
        ]
    
    def analyze(self) -> AnalysisResult:
        print("🔐 ADVANCED SECURITY ANALYZER v9.0")
        print(f"Target: {self.url}")
        print("=" * 70)
        
        try:
            # 1. Fetch and analyze page
            print("\n[1/4] Fetching page content...")
            self._fetch_page()
            
            # 2. Analyze JavaScript for encryption
            print("[2/4] Analyzing JavaScript for encryption patterns...")
            self._analyze_javascript()
            
            # 3. Analyze security headers and responses
            print("[3/4] Analyzing security measures...")
            self._analyze_security()
            
            # 4. Generate results
            print("[4/4] Generating analysis report...")
            result = self._generate_results()
            
            return result
            
        except Exception as e:
            print(f"Error during analysis: {e}")
            import traceback
            traceback.print_exc()
            return self._create_error_result(str(e))
    
    def _fetch_page(self):
        """Fetch page and extract JavaScript"""
        resp = self.session.get(self.url, timeout=15)
        self.page_content = resp.text
        self.soup = BeautifulSoup(self.page_content, 'html.parser')
        
        # Extract all JavaScript
        scripts = self.soup.find_all('script')
        all_js = []
        
        for script in scripts:
            if script.string:
                all_js.append(script.string)
            elif script.get('src'):
                src = script['src']
                if not src.startswith('http'):
                    if src.startswith('//'):
                        src = f"{self.parsed.scheme}:{src}"
                    elif src.startswith('/'):
                        src = f"{self.base_url}{src}"
                    else:
                        src = f"{self.base_url}/{src}"
                
                try:
                    js_resp = self.session.get(src, timeout=10)
                    if js_resp.status_code == 200:
                        all_js.append(js_resp.text)
                except:
                    pass
        
        self.js_content = "\n".join(all_js)
        print(f"   ✓ Page loaded: {len(self.page_content)} chars")
        print(f"   ✓ JavaScript extracted: {len(self.js_content)} chars")
    
    def _analyze_javascript(self):
        """Analyze JavaScript for encryption and security patterns"""
        if not self.js_content:
            print("   ⚠️  No JavaScript content found")
            return
        
        js_lower = self.js_content.lower()
        
        # Look for encryption patterns
        for pattern in self.encryption_patterns:
            matches = re.findall(pattern.pattern, self.js_content, re.IGNORECASE)
            if matches:
                confidence = "high" if len(matches) > 2 else "medium" if len(matches) > 0 else "low"
                
                self.findings.append(SecurityFinding(
                    type="encryption",
                    name=pattern.name,
                    description=pattern.description,
                    detection_method=f"Found {len(matches)} pattern(s) in JavaScript",
                    confidence=confidence,
                    ob_recommendation=pattern.ob_function,
                    example_code=self._generate_example_code(pattern),
                    found_in="javascript"
                ))
                print(f"   🔒 {pattern.name} detected ({confidence} confidence)")
        
        # Look for token generation patterns
        for pattern in self.token_patterns:
            matches = re.findall(pattern["pattern"], self.js_content, re.IGNORECASE)
            if matches:
                self.findings.append(SecurityFinding(
                    type="token",
                    name=pattern["name"],
                    description=pattern["description"],
                    detection_method=f"Found {len(matches)} pattern(s) in JavaScript",
                    confidence="medium",
                    ob_recommendation=pattern["function"],
                    example_code=f"BLOCK:FUNCTION \"{pattern['function']}\"\n  -> VAR \"TOKEN\"",
                    found_in="javascript"
                ))
                print(f"   🔑 {pattern['name']} detected")
        
        # Look for specific libraries
        libraries = [
            ("CryptoJS", "CryptoJS library for cryptography"),
            ("forge", "Forge cryptography library"),
            ("sjcl", "Stanford JavaScript Crypto Library"),
            ("jsencrypt", "JavaScript RSA encryption"),
            ("bcryptjs", "BCrypt for JavaScript"),
            ("crypto-js", "CryptoJS alternative"),
        ]
        
        for lib_name, lib_desc in libraries:
            if lib_name.lower() in js_lower:
                self.findings.append(SecurityFinding(
                    type="library",
                    name=f"{lib_name} Library",
                    description=lib_desc,
                    detection_method="Library import detected",
                    confidence="high",
                    ob_recommendation="Check library documentation",
                    example_code=f"# {lib_name} library detected - check source for encryption methods",
                    found_in="javascript"
                ))
                print(f"   📚 {lib_name} library detected")
    
    def _analyze_security(self):
        """Analyze security headers and other measures"""
        resp = self.session.get(self.base_url, timeout=10)
        
        # Check for Cloudflare
        cf_indicators = ['cf-ray', 'cf-cache-status', '__cfduid', 'cf_clearance']
        cf_found = any(indicator in resp.headers or indicator in resp.cookies 
                      for indicator in cf_indicators)
        
        if cf_found:
            self.findings.append(SecurityFinding(
                type="waf",
                name="Cloudflare Protection",
                description="Cloudflare WAF or challenge protection",
                detection_method="Cloudflare headers/cookies detected",
                confidence="high",
                ob_recommendation="FlareSolverr",
                example_code="BLOCK:FUNCTION \"FlareSolverr\"\n  URL = <URL>\n  -> VAR \"RESPONSE\"",
                found_in="headers"
            ))
            print("   🛡️  Cloudflare protection detected")
        
        # Check for CAPTCHA
        html_lower = self.page_content.lower()
        if 'g-recaptcha' in html_lower:
            self.findings.append(SecurityFinding(
                type="captcha",
                name="reCAPTCHA",
                description="Google reCAPTCHA protection",
                detection_method="reCAPTCHA script/widget detected",
                confidence="high",
                ob_recommendation="SolveRecaptchaV2",
                example_code="BLOCK:FUNCTION \"SolveRecaptchaV2\"\n  SITEKEY = \"EXTRACT_FROM_PAGE\"\n  URL = <URL>\n  -> CAP \"RECAPTCHA_RESPONSE\"",
                found_in="html"
            ))
            print("   🚫 reCAPTCHA detected")
        
        # Check for security headers
        security_headers = {
            'X-Frame-Options': 'Clickjacking protection',
            'X-Content-Type-Options': 'MIME sniffing protection',
            'X-XSS-Protection': 'XSS protection',
            'Content-Security-Policy': 'Content Security Policy',
            'Strict-Transport-Security': 'HSTS enforcement',
        }
        
        for header, desc in security_headers.items():
            if header in resp.headers:
                self.findings.append(SecurityFinding(
                    type="header",
                    name=header,
                    description=desc,
                    detection_method=f"Security header present",
                    confidence="high",
                    ob_recommendation="Include in requests if needed",
                    example_code=f"# Header found: {header}: {resp.headers[header]}",
                    found_in="headers"
                ))
    
    def _generate_example_code(self, pattern: EncryptionPattern) -> str:
        """Generate example OpenBullet code for a pattern"""
        lines = []
        lines.append(f"BLOCK:FUNCTION \"{pattern.ob_function}\"")
        
        for param, value in pattern.parameters.items():
            lines.append(f"  {param} = {value}")
        
        lines.append(f"  -> VAR \"{pattern.name.upper().replace(' ', '_')}\"")
        return "\n".join(lines)
    
    def _generate_results(self) -> AnalysisResult:
        """Generate analysis results"""
        # Calculate risk level
        risk_score = 0
        for finding in self.findings:
            if finding.type == "encryption":
                risk_score += 20
            elif finding.type == "waf":
                risk_score += 30
            elif finding.type == "captcha":
                risk_score += 25
            elif finding.type == "token":
                risk_score += 10
        
        if risk_score >= 70:
            risk_level = "🔴 HIGH"
        elif risk_score >= 40:
            risk_level = "🟡 MEDIUM"
        else:
            risk_level = "🟢 LOW"
        
        # Get required OpenBullet functions
        required_funcs = []
        for finding in self.findings:
            if finding.ob_recommendation and finding.ob_recommendation in OB_FUNCTIONS:
                required_funcs.append(finding.ob_recommendation)
        
        # Remove duplicates
        required_funcs = list(set(required_funcs))
        
        # Generate summary
        encryption_count = len([f for f in self.findings if f.type == "encryption"])
        token_count = len([f for f in self.findings if f.type == "token"])
        security_count = len([f for f in self.findings if f.type in ["waf", "captcha", "header"]])
        
        summary = f"Found {encryption_count} encryption method(s), {token_count} token pattern(s), and {security_count} security measure(s)"
        
        # Generate recommendations
        recommendations = []
        if any(f.type == "waf" for f in self.findings):
            recommendations.append("Use FlareSolverr or cloudscraper for WAF bypass")
        if any(f.type == "captcha" for f in self.findings):
            recommendations.append("Integrate CAPTCHA solving service (2Captcha, AntiCaptcha)")
        if any(f.type == "encryption" for f in self.findings):
            recommendations.append("Check JavaScript source for encryption keys/parameters")
        
        return AnalysisResult(
            url=self.url,
            timestamp=datetime.now().isoformat(),
            security_findings=self.findings,
            encryption_methods=[{"name": f.name, "method": f.ob_recommendation} 
                              for f in self.findings if f.type == "encryption"],
            required_functions=required_funcs,
            risk_level=risk_level,
            summary=summary,
            recommendations=recommendations
        )
    
    def _create_error_result(self, error: str) -> AnalysisResult:
        """Create error result"""
        return AnalysisResult(
            url=self.url,
            timestamp=datetime.now().isoformat(),
            security_findings=[],
            encryption_methods=[],
            required_functions=[],
            risk_level="UNKNOWN",
            summary=f"Analysis failed: {error}",
            recommendations=["Check URL accessibility", "Verify network connection"]
        )

def print_results(result: AnalysisResult):
    """Print analysis results in a readable format"""
    print("\n" + "=" * 70)
    print("SECURITY ANALYSIS REPORT")
    print("=" * 70)
    
    print(f"\n📊 Risk Level: {result.risk_level}")
    print(f"📋 Summary: {result.summary}")
    print(f"🌐 URL: {result.url}")
    print(f"🕐 Analyzed: {result.timestamp}")
    
    if not result.security_findings:
        print("\nℹ️  No security measures detected - this may be a simple login")
        return
    
    # Group findings by type
    encryption_findings = [f for f in result.security_findings if f.type == "encryption"]
    token_findings = [f for f in result.security_findings if f.type == "token"]
    security_findings = [f for f in result.security_findings if f.type in ["waf", "captcha", "header", "library"]]
    
    # Print encryption findings
    if encryption_findings:
        print("\n🔒 ENCRYPTION METHODS DETECTED:")
        for finding in encryption_findings:
            print(f"  • {finding.name}")
            print(f"    Description: {finding.description}")
            print(f"    Detection: {finding.detection_method}")
            print(f"    Confidence: {finding.confidence.upper()}")
            print(f"    OpenBullet Function: {finding.ob_recommendation}")
            print(f"    Found in: {finding.found_in}")
            print()
    
    # Print token findings
    if token_findings:
        print("\n🔑 TOKEN GENERATION DETECTED:")
        for finding in token_findings:
            print(f"  • {finding.name}")
            print(f"    Description: {finding.description}")
            print(f"    OpenBullet Function: {finding.ob_recommendation}")
            print()
    
    # Print security findings
    if security_findings:
        print("\n🛡️  SECURITY MEASURES DETECTED:")
        for finding in security_findings:
            print(f"  • {finding.name}")
            print(f"    Type: {finding.type.upper()}")
            print(f"    Description: {finding.description}")
            if finding.ob_recommendation:
                print(f"    Bypass: {finding.ob_recommendation}")
            print()
    
    # Print required OpenBullet functions
    if result.required_functions:
        print("\n⚙️  REQUIRED OPENBULLET FUNCTIONS:")
        for func in result.required_functions:
            print(f"  • {func}")
    
    # Print example code for key findings
    print("\n💻 EXAMPLE OPENBULLET CODE:")
    print("-" * 40)
    
    # Show examples for first 3 significant findings
    significant_findings = [f for f in result.security_findings 
                          if f.type in ["encryption", "waf", "captcha"]]
    
    for i, finding in enumerate(significant_findings[:3]):
        print(f"\n# Example for {finding.name}:")
        print(finding.example_code)
    
    # General recommendations
    if result.recommendations:
        print("\n💡 RECOMMENDATIONS:")
        for rec in result.recommendations:
            print(f"  • {rec}")
    
    print("\n" + "=" * 70)
    print("ANALYSIS COMPLETE")
    print("=" * 70)

def main():
    parser = argparse.ArgumentParser(description='Advanced Security Analyzer v9.0')
    parser.add_argument('-u', '--url', required=True, help='URL to analyze')
    parser.add_argument('-p', '--proxy', help='Proxy server (http://host:port)')
    parser.add_argument('-j', '--json', help='Save results as JSON file')
    
    args = parser.parse_args()
    
    analyzer = SecurityAnalyzer(args.url, args.proxy)
    result = analyzer.analyze()
    
    # Print results
    print_results(result)
    
    # Save to JSON if requested
    if args.json:
        try:
            result_dict = {
                "url": result.url,
                "timestamp": result.timestamp,
                "risk_level": result.risk_level,
                "summary": result.summary,
                "security_findings": [
                    {
                        "type": f.type,
                        "name": f.name,
                        "description": f.description,
                        "confidence": f.confidence,
                        "ob_function": f.ob_recommendation,
                        "found_in": f.found_in
                    }
                    for f in result.security_findings
                ],
                "required_functions": result.required_functions,
                "recommendations": result.recommendations
            }
            
            with open(args.json, 'w', encoding='utf-8') as f:
                json.dump(result_dict, f, indent=2, ensure_ascii=False)
            
            print(f"\n💾 Results saved to: {args.json}")
            
        except Exception as e:
            print(f"\n⚠️  Failed to save JSON: {e}")

if __name__ == "__main__":
    main()