"""
CacheDeceptionHunter - Cache Analyzer
精确判断哪些 URL 真正触发了缓存，并验证漏洞可用性
"""

import time
import hashlib
from typing import List, Optional, Dict, Tuple
from dataclasses import dataclass
from requester import RequestResult, BurpProxySender

@dataclass
class CacheFinding:
    """一个已确认的缓存欺骗漏洞"""
    url: str
    original_response_hash: str
    cached_response_hash: str
    cache_header_first: str
    cache_header_second: str
    is_cached: bool
    contains_sensitive_data: bool
    confidence: str  # "confirmed", "likely", "possible"

class CacheAnalyzer:
    """缓存行为分析器"""
    
    # 不同缓存服务器使用的响应头
    CACHE_HEADERS = [
        'X-Cache', 'X-Cache-Lookup', 'X-Cache-Status',
        'CF-Cache-Status', 'X-Drupal-Cache', 'X-Varnish',
        'Age', 'X-Cache-Hits', 'X-Served-By', 'X-Timer',
        'X-Backend', 'Cache-Control', 'X-Cache-Key'
    ]
    
    # 敏感数据模式
    SENSITIVE_PATTERNS = [
        'API Key', 'apikey', 'api_key', 'api-key',
        'secret', 'token', 'password', 'passwd',
        'credit card', 'ssn', 'social security',
        'birthday', 'address', 'phone', 'email'
    ]
    
    def __init__(self, sender: BurpProxySender):
        self.sender = sender
    
    def analyze_single(
        self, 
        base_url: str, 
        path: str, 
        cookies: Optional[Dict[str, str]] = None
    ) -> Optional[CacheFinding]:
        """
        对单个 URL 进行完整的缓存分析
        
        步骤：
        1. 发送第一次请求，记录响应内容和缓存头
        2. 在 2 秒内发送第二次相同请求
        3. 比较两次响应，判断是否命中缓存
        """
        
        # 第一次请求
        result1 = self.sender.send_request(
            method="GET",
            base_url=base_url,
            payload_path=path,
            cookies=cookies
        )
        
        if not result1:
            return None
        
        # 短暂等待后第二次请求
        time.sleep(1.5)
        
        result2 = self.sender.send_request(
            method="GET",
            base_url=base_url,
            payload_path=path,
            cookies=cookies
        )
        
        if not result2:
            return None
        
        # 分析缓存行为
        return self._analyze_results(
            path=path,
            base_url=base_url,
            result1=result1,
            result2=result2
        )
    
    def analyze_batch(
        self,
        base_url: str,
        suspicious_results: List[RequestResult],
        cookies: Optional[Dict[str, str]] = None
    ) -> List[CacheFinding]:
        """批量分析可疑结果"""
        findings = []
        total = len(suspicious_results)
        
        print(f"\n🔍 开始缓存分析，共 {total} 个可疑 URL...")
        
        for i, r in enumerate(suspicious_results, 1):
            print(f"   [{i}/{total}] 分析: {r.url}")
            
            finding = self.analyze_single(
                base_url=base_url,
                path=r.payload.path,
                cookies=cookies
            )
            
            if finding and finding.is_cached:
                findings.append(finding)
                print(f"      ✅ 确认缓存: {finding.confidence}")
        
        print(f"\n🏁 分析完成，发现 {len(findings)} 个缓存命中\n")
        return findings
    
    def verify_with_different_session(
        self,
        url: str,
        base_url: str,
        original_cookies: Dict[str, str],
        new_cookies: Optional[Dict[str, str]] = None
    ) -> bool:
        """
        关键验证：用不同身份的会话（或完全不带 Cookie）访问同一 URL，
        检查是否仍然返回之前的敏感数据。
        
        如果返回了相同内容，说明缓存确实跨用户共享了敏感数据。
        """
        
        # 不带 Cookie 或使用另一个用户的 Cookie 发起请求
        result = self.sender.send_request(
            method="GET",
            base_url=base_url,
            payload_path=url,
            cookies=new_cookies or {}
        )
        
        if not result:
            return False
        
        # 检查是否包含敏感数据
        is_sensitive = self._contains_sensitive_data(result.body)
        is_cache_hit = self._is_cache_hit(result.headers)
        
        return is_sensitive and is_cache_hit
    
    def _analyze_results(
        self,
        path: str,
        base_url: str,
        result1: RequestResult,
        result2: RequestResult
    ) -> CacheFinding:
        """分析两次请求的结果，判断缓存行为"""
        
        # 计算响应体哈希，用于比较内容是否相同
        hash1 = hashlib.md5(result1.body.encode()).hexdigest()
        hash2 = hashlib.md5(result2.body.encode()).hexdigest()
        
        # 检查缓存头
        cache1 = self._extract_cache_headers(result1.headers)
        cache2 = self._extract_cache_headers(result2.headers)
        
        # 判断是否命中缓存
        is_cached = False
        confidence = "possible"
        
        # 明确显示缓存命中
        if self._is_cache_hit(result2.headers):
            is_cached = True
            confidence = "confirmed"
        
        # 内容相同 + 有缓存头 = 极可能缓存
        elif hash1 == hash2 and (cache1 or cache2):
            is_cached = True
            confidence = "likely"
        
        # 内容相同但无缓存头 = 可能缓存（需进一步验证）
        elif hash1 == hash2 and result1.status_code == 200:
            is_cached = True
            confidence = "possible"
        
        # 检测敏感数据
        contains_sensitive = self._contains_sensitive_data(result1.body)
        
        full_url = f"{base_url.rstrip('/')}{path}"
        
        return CacheFinding(
            url=full_url,
            original_response_hash=hash1,
            cached_response_hash=hash2,
            cache_header_first=cache1,
            cache_header_second=cache2,
            is_cached=is_cached,
            contains_sensitive_data=contains_sensitive,
            confidence=confidence
        )
    
    def _extract_cache_headers(self, headers: Dict[str, str]) -> str:
        """提取缓存相关的响应头"""
        cache_headers = {}
        for header in self.CACHE_HEADERS:
            if header.lower() in {k.lower() for k in headers}:
                value = headers.get(header) or headers.get(header.lower())
                if value:
                    cache_headers[header] = value
        return str(cache_headers) if cache_headers else ""
    
    def _is_cache_hit(self, headers: Dict[str, str]) -> bool:
        """判断响应头是否明确表示缓存命中"""
        hit_patterns = ['hit', 'HIT', 'Hit', 'yes', 'True', '1']
        
        for header in self.CACHE_HEADERS:
            value = headers.get(header) or headers.get(header.lower())
            if value and any(p in str(value) for p in hit_patterns):
                return True
        
        # Age 头存在通常意味着缓存
        if 'Age' in headers or 'age' in {k.lower() for k in headers}:
            return True
        
        return False
    
    def _contains_sensitive_data(self, body: str) -> bool:
        """检查响应体是否包含敏感信息"""
        body_lower = body.lower()
        for pattern in self.SENSITIVE_PATTERNS:
            if pattern.lower() in body_lower:
                return True
        return False