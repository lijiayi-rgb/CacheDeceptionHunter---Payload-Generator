#!/usr/bin/env python3
"""
CacheDeceptionHunter - Automated Web Cache Deception Scanner
主扫描控制器，负责参数解析、Payload生成、请求发送和缓存分析
"""

import argparse
import sys
from payload_gen import AdaptivePayloadGenerator
from requester import BurpProxySender
from cache_analyzer import CacheAnalyzer


def parse_cookies(cookie_string: str) -> dict:
    """将 Cookie 字符串解析为字典"""
    cookies = {}
    if cookie_string:
        for pair in cookie_string.split(';'):
            pair = pair.strip()
            if '=' in pair:
                key, value = pair.split('=', 1)
                cookies[key.strip()] = value.strip()
    return cookies


def main():
    # 解析命令行参数
    parser = argparse.ArgumentParser(description='CacheDeceptionHunter - Web缓存欺骗漏洞扫描器')
    parser.add_argument('--base-url', required=True, 
                        help='目标网站根地址，例如 https://example.com')
    parser.add_argument('--path', default='/my-account', 
                        help='要测试的端点路径，例如 /my-account')
    parser.add_argument('--cookie', 
                        help='登录后的 Cookie 字符串，格式: "key1=value1; key2=value2"')
    parser.add_argument('--delay', type=float, default=0.3, 
                        help='请求之间的延迟（秒），默认0.3')
    parser.add_argument('--proxy', default='http://127.0.0.1:8081',
                        help='Burp Suite 代理地址，默认 http://127.0.0.1:8081')
    parser.add_argument('--no-analysis', action='store_true',
                        help='跳过缓存分析，仅输出可疑URL')
    
    args = parser.parse_args()
    
    # 解析 Cookie
    cookies = parse_cookies(args.cookie)
    
    print(f"\n{'='*60}")
    print(f"🎯 目标: {args.base_url}{args.path}")
    print(f"🍪 Cookie: {'已设置' if cookies else '未设置'}")
    print(f"⏱️  请求间隔: {args.delay}秒")
    print(f"🔌 代理: {args.proxy}")
    print(f"{'='*60}\n")
    
    # 初始化组件
    gen = AdaptivePayloadGenerator(llm_client=None, use_ai=False)  # 先使用规则引擎，AI 稍后启用
    sender = BurpProxySender(proxy_url=args.proxy)
    
    # 生成 Payload
    print("🔧 正在生成测试 Payload...")
    payloads = gen.generate_initial_payloads(
        base_path=args.path,
        base_url=args.base_url
    )
    print(f"✅ 生成了 {len(payloads)} 个 Payload\n")
    
    # 批量发送请求
    results = sender.send_payloads_batch(
        base_url=args.base_url,
        payloads=payloads,
        cookies=cookies,
        delay=args.delay
    )
    
    # 初步筛选可疑结果
    suspicious = [r for r in results if r and _is_suspicious(r)]
    
    print(f"\n{'='*60}")
    print(f"📊 扫描完成: 总共 {len(results)} 个请求，{len(suspicious)} 个可疑 URL")
    print(f"{'='*60}\n")
    
    if suspicious:
        print("⚠️ 可疑 URL 列表:")
        for r in suspicious:
            print(f"   - {r.url}")
        print()
        
        if not args.no_analysis:
            # 启动缓存分析器进行深度分析
            print("🔍 正在启动缓存行为分析...")
            analyzer = CacheAnalyzer(sender)
            findings = analyzer.analyze_batch(
                base_url=args.base_url,
                suspicious_results=suspicious,
                cookies=cookies
            )
            
            # 输出最终确认的漏洞
            print("\n" + "="*60)
            print("🏁 最终确认的缓存欺骗漏洞")
            print("="*60)
            if findings:
                for f in findings:
                    print(f"✅ [{f.confidence.upper()}] {f.url}")
                    print(f"   包含敏感数据: {f.contains_sensitive_data}")
                    print(f"   缓存头(首次): {f.cache_header_first}")
                    print(f"   缓存头(二次): {f.cache_header_second}")
                    print("-"*60)
            else:
                print("❌ 未发现确认的缓存欺骗漏洞")
                print("   (目标可能未启用缓存，或缓存规则不匹配)")
    else:
        print("✅ 未发现任何可疑 URL，目标似乎不存在路径映射差异。")
    
    print()


def _is_suspicious(result) -> bool:
    """检查响应是否包含敏感信息（可自定义扩展）"""
    sensitive_keywords = [
        'API Key', 'apikey', 'api_key', 'api-key',
        'secret', 'token', 'password',
        'credit card', 'email', 'phone'
    ]
    body_lower = result.body.lower()
    for keyword in sensitive_keywords:
        if keyword.lower() in body_lower:
            return True
    return False


if __name__ == '__main__':
    main()