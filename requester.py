"""
CacheDeceptionHunter - HTTP Request Sender
通过 Burp Suite 代理发送请求，支持并发、超时和重试
"""

import time
import httpx
from typing import List, Optional, Dict, Any
from dataclasses import dataclass
from payload_gen import Payload

@dataclass
class RequestResult:
    """单个请求的完整结果"""
    payload: Payload          # 使用的 Payload
    url: str                  # 完整请求 URL
    method: str               # HTTP 方法
    status_code: int          # 状态码
    headers: Dict[str, str]   # 响应头
    body: str                 # 响应体 (文本格式)
    elapsed_seconds: float    # 请求耗时

class BurpProxySender:
    """
    通过 Burp Suite 代理发送 HTTP 请求
    
    所有请求都会经过 Burp 的代理 (127.0.0.1:8080)，
    因此你可以在 Burp 的 Proxy > HTTP history 中查看所有流量
    """

    def __init__(
        self,
        proxy_url: str = "http://127.0.0.1:8080",
        timeout: int = 15,
        max_retries: int = 2
    ):
        # 配置代理
        self.client = httpx.Client(
            proxy=proxy_url,
            timeout=timeout,
            verify=False,  # 信任 Burp 的 CA 证书
            headers={
                "User-Agent": "CacheDeceptionHunter/1.0"
            }
        )
        self.max_retries = max_retries

    def send_request(
        self,
        method: str,
        base_url: str,
        payload_path: str,
        cookies: Optional[Dict[str, str]] = None,
        additional_headers: Optional[Dict[str, str]] = None
    ) -> Optional[RequestResult]:
        """
        发送单个 HTTP 请求，并返回完整响应
        
        Args:
            method: HTTP 方法 (GET/POST)
            base_url: 基础 URL (如 https://example.com)
            payload_path: Payload 路径 (如 /my-account/abc.js)
            cookies: 可选的 cookie 字典，用于身份认证
            additional_headers: 额外的请求头
        """
        # 构建完整 URL
        url = f"{base_url.rstrip('/')}{payload_path}"
        
        # 合并请求头
        headers = {}
        if additional_headers:
            headers.update(additional_headers)
        
        # 发送请求，带重试机制
        for attempt in range(self.max_retries + 1):
            try:
                start_time = time.time()
                response = self.client.request(
                    method=method,
                    url=url,
                    headers=headers,
                    cookies=cookies
                )
                elapsed = time.time() - start_time
                
                # 读取响应体 (有大小限制，防止 OOM)
                try:
                    body = response.text[:50000]  # 限制 50KB
                except:
                    body = ""
                
                return RequestResult(
                    payload=Payload(path=payload_path),
                    url=url,
                    method=method,
                    status_code=response.status_code,
                    headers=dict(response.headers),
                    body=body,
                    elapsed_seconds=elapsed
                )
                
            except httpx.TimeoutException:
                print(f"⏱️  超时 (尝试 {attempt+1}/{self.max_retries}): {url}")
                if attempt == self.max_retries:
                    return None
            except Exception as e:
                print(f"❌ 请求失败: {url} - {e}")
                return None

    def send_payloads_batch(
        self,
        base_url: str,
        payloads: List[Payload],
        cookies: Optional[Dict[str, str]] = None,
        delay: float = 0.1  # 请求间隔，避免触发速率限制
    ) -> List[RequestResult]:
        """
        批量发送 Payload 列表
        
        Args:
            base_url: 目标基础 URL
            payloads: Payload 列表
            cookies: 登录凭证
            delay: 请求之间的间隔 (秒)
        """
        results = []
        total = len(payloads)
        
        print(f"\n📤 开始发送 {total} 个请求...")
        
        for i, payload in enumerate(payloads, 1):
            print(f"   [{i}/{total}] {payload.path}")
            
            result = self.send_request(
                method=payload.method,
                base_url=base_url,
                payload_path=payload.path,
                cookies=cookies
            )
            
            if result:
                results.append(result)
            
            # 请求间隔
            if i < total:
                time.sleep(delay)
        
        print(f"✅ 完成，成功发送 {len(results)}/{total} 个请求\n")
        return results