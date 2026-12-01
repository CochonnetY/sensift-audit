"""全量规则准确度 / 置信度评测基线（可复现）。

运行：
    python -m unittest tests.test_rule_accuracy -v     # 回归断言
    python tests/test_rule_accuracy.py                  # 打印通测报告

设计要点：
1. **逐规则隔离评测**：每个正样本只启用它对应的那一条规则。全规则集下
   同值命中会被引擎的 `_collapse_same_value` 按「风险 > 置信度」归并，
   generic-api-key 会吞掉 tencent-secret-key 等兄弟规则——那是设计内的
   去重，不能据此判定某条规则「不工作」。隔离模式才能测出规则本身的召回。
2. **全规则集对照**：另跑一遍全量，记录归并后的实体是否正确，作为观测数据。
3. **负样本零误报**：文档示例、占位/模板、顺序/键盘串、UI 提示语、数值字段、
   版本号、UUID/hash、署名邮箱、HTML 属性、掩码等一律要求 0 命中。
4. **置信度校准**：强校验规则命中必须标 checksum；仅形态过滤的不得冒充
   checksum；真阳性置信度须达默认阈值。
5. **误报防线回归**：钉死新增防误报手段对应的探针，并配真阳性对照，
   防止「为了降误报把真凭据一起压掉」。

语料全部为合成值（字符池循环、程序生成的合法校验位），不含任何真实凭据。
"""

from __future__ import annotations

import base64
import sys
import unittest
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from senscan import detectors, utils as U  # noqa: E402
from senscan.models import VALID_CHECKSUM  # noqa: E402
from senscan.rules import RULES  # noqa: E402

MIN_CONF = 0.55

# ---------------------------------------------------------------- 合成值工具

_POOL = "Q7mN4pW2xR9tK5vLZb3Hd8Yu6Fs1Gj0AkPc3Nx8BwMe5Tr2Vh"  # 50 字符高熵池
_HEXPOOL = "9f2c4a7b8e1d3c5a0b6d9e2f4a7c1b83d5e6f"


def hs(n: int) -> str:
    """n 位高熵字母数字串（确定性，非真实凭据）。"""
    return (_POOL * 8)[:n]


def hx(n: int) -> str:
    """n 位高熵十六进制串。"""
    return (_HEXPOOL * 8)[:n]


HEX32 = hx(32)
HEX64 = hx(64)
IMEI = "861234567890127"           # Luhn 校验位已算好
ID_CARD = "11010519491231002X"      # GB 11643 校验位已算好
PHONE = "13912345678"
BANK_CARD = "622202123456789" + U.luhn_check_digit("622202123456789")
ICCID = "8986012345678901234" + U.luhn_check_digit("8986012345678901234")
UUID = "550e8400-e29b-41d4-a716-446655440000"
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV"
B64_PRIV = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg" + hs(40)
B64_PUB = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE" + hs(40)
PEM_BODY = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldY" + "WVo=" * 18
IMSI = "460" + "7" * 12

# ---------------------------------------------------------------- 正样本语料
# rule_id -> 一段能触发该规则的文本。覆盖 RULES 全量（84 条）。
POSITIVE: dict[str, str] = {
    "pem-private-key-block": f"-----BEGIN RSA PRIVATE KEY-----\n{PEM_BODY}\n-----END RSA PRIVATE KEY-----",
    "pem-private-key-header": f"-----BEGIN PRIVATE KEY-----\n{PEM_BODY}",
    "putty-private-key": "PuTTY-User-Key-File-3: ssh-rsa",
    "gcp-service-account": '"type": "service_account", "private_key_id": "abc"',
    "aws-access-key-id": "AKIA" + hs(16).upper(),
    "aws-secret-access-key": "aws_secret_access_key = " + hs(40),
    "github-pat": "ghp_" + hs(36),
    "github-fine-grained-pat": "github_pat_" + hs(82),
    "gitlab-pat": "glpat-" + hs(24),
    "npm-token": "npm_" + hs(36),
    "pypi-token": "pypi-AgEIcHlwaS5vcmc" + hs(60),
    "vercel-token": "vercel_" + hs(24),
    "linear-token": "lin_api_" + hs(40),
    "notion-token": "secret_" + hs(43),
    "openai-key": "sk-" + hs(40),
    "anthropic-key": "sk-ant-" + hs(40),
    "huggingface-token": "hf_" + hs(36),
    "stripe-key": "sk_live_" + hs(24),
    "square-token": "sq0atp-" + hs(32),
    "paypal-braintree-token": "access_token$production$ab12cd34ef56ab12$" + HEX32,
    "slack-bot-token": "xoxb-1234567890-" + hs(24),
    "slack-app-token": "xapp-1-A123-4567890123-" + hs(24).lower(),
    "slack-webhook": "https://hooks.slack.com/services/T000/B000/" + hs(40),
    "discord-webhook": "https://discord.com/api/webhooks/123456789012345678/" + hs(60),
    "telegram-bot-token": "123456789:AA" + hs(33),
    "sendgrid-token": "SG." + hs(66),
    "mailgun-key": "mailgun_apikey: key-" + hx(32),
    "twilio-api-key": "SK" + HEX32,
    "aliyun-access-key-id": "LTAI" + hs(16),
    "aliyun-access-key-secret": "access_key_secret = " + hs(30),
    "tencent-secret-id": "AKID" + hs(24),
    "tencent-secret-key": "secret_key = " + hs(32),
    "huawei-ak-sk": "huawei_ak = " + hs(24),
    "wechat-app-secret": "app_secret = " + hs(32),
    "session-id": "jsessionid = " + hs(24),
    "wechat-session-key": "session_key = " + B64_PRIV[:28],
    "generic-api-key": "api_key = " + hs(32),
    "jwt": JWT,
    "bearer-token": "Authorization: Bearer " + hs(32),
    "generic-token": "access_token = " + hs(32),
    "basic-auth-header": "Authorization: Basic " + base64.b64encode(b"svcuser:S3cr3t!Pass9").decode(),
    "password-inline": "password = " + hs(16),
    "wifi-psk": '{"psk": "WifiP@ss2024", "ssid": "office"}',
    "otp": "verification code: 483921",
    "json-private-key-field": '"PrivateKey": "' + B64_PRIV + '"',
    "der-private-key-bare": B64_PRIV,
    "json-public-key-field": '"PublicKey": "' + B64_PUB + '"',
    "der-public-key-bare": B64_PUB,
    "iot-device-secret": "device_secret: " + hs(24),
    "iot-product-key": "product_key: " + hs(16),
    "iot-device-name": "device_name: livingRoomSensor01",
    "iot-device-secret-abbrev": "Using device triplet, DS=" + hs(16),
    "iot-product-key-abbrev": "Using device triplet, PK=" + hs(16),
    "iot-device-name-abbrev": "Using device triplet, DN=" + hs(16),
    "iot-cloud-ak-sk-abbrev": "aliyun accesskey SK=" + hs(16),
    "iot-triplet-inline": "Using device triplet: PK=" + hs(16) + ", DN=" + hs(16) + ", DS=" + hs(16),
    "db-uri-credential": "mysql://admin:S3cr3t!Pass9@db.internal:3306/app",
    "jdbc-credential": "jdbc:mysql://host:3306/db?password=S3cr3t!Pass9",
    "http-basic-uri": "https://admin:S3cr3t!Pass9@es.internal:9200/_cat",
    "signed-url-aliyun-oss": "https://b.oss-cn.aliyuncs.com/f?OSSAccessKeyId=" + hs(16) + "&Expires=1&Signature=abc",
    "signed-url-aws-s3": "https://b.s3.amazonaws.com/f?X-Amz-Signature=" + hs(40),
    "signed-url-tencent-cos": "https://b.cos.ap-gz.myqcloud.com/f?q-sign-algorithm=sha1&q-ak=" + hs(16),
    "signed-url-qiniu": "https://cdn.corp-internal.cn/f?token=" + hs(16) + ":" + hs(24),
    "signed-url-azure-sas": "sv=2024-01-01&ss=b&sig=" + hs(40),
    "azure-storage-account-key": "AccountKey=" + base64.b64encode(bytes(range(64))).decode(),
    "aws-session-token": "aws_session_token = " + hs(120),
    "rtsp-credential": "rtsp://admin:S3cr3t!Pass9@cam.internal/stream1",
    "cn-id-card": "idcard: " + ID_CARD,
    "cn-mobile": "联系方式 " + PHONE,
    "bank-card": "bank card number: " + BANK_CARD,
    "email": "email: zhang.san@corp-internal.cn",
    "imei": "imei: " + IMEI,
    "imeisv": "imeisv: " + IMEI[:14] + "42",
    "imsi": '"imsi": "' + IMSI + '"',
    "iccid": "iccid: " + ICCID,
    "oaid": "oaid: " + UUID,
    "idfa": "idfa: " + UUID,
    "device-uuid-bare": "device uuid: " + UUID,
    "device-serial": "serial_no: SN2024AB12CD34",
    "mac-address": "mac: 3C:22:FB:1A:9D:70",
    "mac-address-dot": "hwaddr: 3c22.fb1a.9d70",
    "ltk": "ltk: " + HEX32,
    "cert-fingerprint-colon": "sha1 fingerprint: " + ":".join(hx(40)[i:i + 2] for i in range(0, 40, 2)),
    "cert-fingerprint-hex": "certificate fingerprint: " + HEX64,
}

# ---------------------------------------------------------------- 负样本语料
# (分组, 标签, 文本)。全部要求默认阈值下 0 命中。
NEGATIVE: list[tuple[str, str, str]] = [
    # 文档 / 示例语境：值形状合法、高熵，但周围是明确示例信号
    ("example-context", "e.g. 前缀", "e.g. api_key = sk-" + hs(40)),
    ("example-context", "for example", "For example: ghp_" + hs(36)),
    ("example-context", "replace with", 'api_key = "sk-' + hs(40) + '"  # replace with your key'),
    ("example-context", "dummy 注释", "Sample configuration: password: " + hs(16) + "  (dummy value)"),
    ("example-context", "右侧 example", 'token = "' + hs(20) + '" (example only)'),
    ("example-context", "中文示例", "示例：api_key = sk-" + hs(40)),
    ("example-context", "中文请替换", '密码 = "' + hs(16) + '"  # 请替换为真实值'),
    ("example-context", "your_ 键名", 'your_api_key = "sk-' + hs(40) + '"'),
    ("example-context", "TODO 注释", "TODO set AWS_SECRET=" + hs(58)),
    # 占位 / 模板 / 脱敏
    ("placeholder", "模板变量", 'password = "${DB_PASSWORD}"  token = "{{auth_token}}"'),
    ("placeholder", "掩码", "password: ********  api_key: xxxxxxxx"),
    ("placeholder", "尖括号占位", 'password = "<YOUR_PASSWORD>"'),
    ("placeholder", "官方示例 key", "AKIAIOSFODNN7EXAMPLE"),
    ("placeholder", "changeme", "api_key: changeme123456789"),
    # 占位词写在「值内部」（真实语料 api-reference.md L20 形态）：值符合
    # token 字符集，前缀/alpha/示例语境三道判据都够不着
    ("placeholder", "值内占位词", "X-Device-Token: dt_YOUR_TOKEN_HERE"),
    ("placeholder", "CHANGE_ME 分段", "device_secret: CHANGE_ME"),
    ("placeholder", "your-secret-here", "device_secret: your-secret-here"),
    # 顺序 / 键盘串
    ("sequential", "abcdef+数字", "secret_key = abcdefghijklmnopqrstuvwxyz0123456789"),
    ("sequential", "数字递增", "api_key = 12345678901234567890123456789012"),
    ("sequential", "数字递减", "api_key = 98765432109876543210987654321098"),
    ("sequential", "qwerty", "api_key = qwertyuiopasdfghjklzxcvbnm123456"),
    ("sequential", "fedcba 逆序", "api_key = fedcbazyxwvutsrqponmlkjihgfedcba"),
    ("sequential", "全 A", "api_key = " + "A" * 32),
    ("sequential", "ABAB", "api_key = " + "AB" * 16),
    # UI 提示语 / 驼峰占位文案
    ("ui-phrase", "PleaseEnter", '"device_name": "PleaseEnterYourDeviceName"'),
    ("ui-phrase", "EnterYour", '"device_name": "EnterYourDeviceNameHere"'),
    ("ui-phrase", "SelectA", '"client_id": "SelectADeviceFromTheList"'),
    ("ui-phrase", "YourName", '"device_name": "YourDeviceNameGoesHere"'),
    ("ui-phrase", "中文提示", '"device_name": "请输入设备名称"'),
    # 数值字段 / 时间戳 / 版本号
    ("numeric", "size 裸数字", '{"size": 13812345678, "count": 13900000000}'),
    ("numeric", "timestamp", "ts=1700000000000 elapsed=13800138000"),
    ("numeric", "点分版本号", "build 2026.1029.0000  version 1.2.3.4"),
    # UUID / hash / commit id
    ("hash-id", "request id UUID", "request_id=" + UUID),
    ("hash-id", "commit sha", "commit da39a3ee5e6b4b0d3255bfef95601890afd80709"),
    ("hash-id", "裸 sha256", "checksum: " + "a" * 64),
    # 邮箱 / 署名 / HTML 属性
    ("misc", "开源署名", "// Author: Some One <noreply@apache.org>"),
    ("misc", "HTML 属性", 'password: "[type=password]"  api_key: "[name=key]"'),
    ("misc", "连接串示例", "mysql://user:password@host/db (see README)"),
    ("misc", "IPv6", "addr = 2001:0db8:85a3:0000:0000:8a2e:0370:7334"),
    ("misc", "广播 MAC", "mac = ff:ff:ff:ff:ff:ff"),
    ("misc", "策略词", "密码策略: 8位以上  密钥管理: 见文档"),
    # MQTT 客户端标识不是设备名（真实语料 apm-export.json L28 / app.log L3）
    ("misc", "MQTT client_id", '{"mqtt": {"client_id": "gw-7f3a91"}}'),
    ("misc", "client_id 裸写", "mqtt connect client_id: gw-7f3a91"),
]

# ---------------------------------------------------------------- 真阳性对照
# 防误报手段不能误伤真凭据：这些必须仍命中。
POSITIVE_CONTROL: list[tuple[str, str, str]] = [
    ("真高熵 api_key", "api_key = " + hs(32), "API_KEY"),
    ("真口令", "password = " + hs(16), "PASSWORD"),
    ("真设备名", '"device_name": "livingRoomSensor01"', "IOT_DEVICE_NAME"),
    ("真手机号", "联系方式 " + PHONE, "PHONE"),
    ("真身份证", "idcard: " + ID_CARD, "ID_CARD"),
    ("真 LTAI", "accessKeyId: LTAI5tGnQp8xKv2mZw9rYb7c", "API_KEY"),
    ("真 sk-proj", "token = sk-proj-" + hs(40), "API_KEY"),
    ("真 PEM", "-----BEGIN RSA PRIVATE KEY-----\n" + PEM_BODY + "\n-----END RSA PRIVATE KEY-----", "PRIVATE_KEY"),
    ("真 JWT", JWT, "TOKEN"),
    ("真 MAC", "mac: 3C:22:FB:1A:9D:70", "MAC"),
    ("真 IMEI", "imei: " + IMEI, "IMEI"),
    # 示例语境降权不能误伤真实日志：这些词在 APM / 任务号 / 统计字段里高频出现
    ("sample_rate 同行", "sample_rate=0.1 api_key = " + hs(32), "API_KEY"),
    ("sampling 同行", '{"sampling":true,"api_key":"' + hs(32) + '"}', "API_KEY"),
    ("TODO 任务号同行", "TODO-1234 password = " + hs(16), "PASSWORD"),
    ("测试环境同行", "test_env password = " + hs(16), "PASSWORD"),
    ("样例数量同行", "样例数量=3 api_key = " + hs(32), "API_KEY"),
    ("示例词在下一行", "api_key = " + hs(32) + "\n# for example above is prod", "API_KEY"),
]

# 示例语境误报专项（值本身高熵合法，靠周围文字才判得出是文档示例）
EXAMPLE_FALSE_POSITIVES: list[tuple[str, str]] = [
    ("replace with", 'api_key = "sk-' + hs(40) + '"  # replace with your key'),
    ("dummy value", "Sample configuration: password: " + hs(16) + "  (dummy value)"),
    ("中文示例", "示例：api_key = sk-" + hs(40)),
    ("中文请替换", '密码 = "' + hs(16) + '"  # 请替换为真实值'),
    ("your_api_key 键名", 'your_api_key = "sk-' + hs(40) + '"'),
    ("e.g.", "e.g. api_key = sk-" + hs(40)),
    ("for example", "For example: ghp_" + hs(36)),
]

# ---------------------------------------------------------------- 评测核心

STRONG_IDS = frozenset({
    "luhn", "jwt", "pem_body", "basic_auth", "cn_id_card", "bank_card",
    "iccid", "cred_uri", "jdbc_cred", "der_private", "der_public", "der_key",
})


def evaluate() -> dict:
    """跑全量评测，返回结构化结果（供断言与报告共用）。"""
    by_id = {r.id: r for r in RULES}
    rules_total = len(RULES)

    # 1) 逐规则隔离召回
    isolated: list[dict] = []
    for rid, text in POSITIVE.items():
        rule = by_id[rid]
        fs = detectors.detect(text, "eval.log", MIN_CONF, {}, rules=(rule,))
        f = next((x for x in fs if x.rule_id == rid), None)
        isolated.append({
            "rule_id": rid, "entity": rule.entity, "recalled": f is not None,
            "confidence": round(f.confidence, 3) if f else None,
            "validation": f.validation if f else None,
            "base_confidence": rule.base_confidence,
            "strong": bool(set(rule.validators) & STRONG_IDS),
            "context_required": rule.context_required,
        })

    # 2) 全规则集对照：归并后实体是否正确
    full_merged: list[dict] = []
    for rid, text in POSITIVE.items():
        rule = by_id[rid]
        fs = detectors.detect(text, "eval.log", MIN_CONF, {})
        ents = sorted({f.entity for f in fs})
        full_merged.append({
            "rule_id": rid, "expected_entity": rule.entity,
            "entities": ents, "entity_ok": rule.entity in ents,
        })

    # 3) 负样本零误报
    negatives = []
    for group, label, text in NEGATIVE:
        fs = detectors.detect(text, "neg.log", MIN_CONF, {})
        negatives.append({
            "group": group, "label": label, "clean": len(fs) == 0,
            "hits": [(f.entity, f.rule_id, round(f.confidence, 2)) for f in fs],
        })

    # 4) 真阳性对照
    controls = []
    for label, text, entity in POSITIVE_CONTROL:
        fs = detectors.detect(text, "ctl.log", MIN_CONF, {})
        controls.append({
            "label": label, "entity": entity, "kept": entity in {f.entity for f in fs},
            "hits": [f.entity for f in fs],
        })

    # 5) 示例语境专项误报
    examples = []
    for label, text in EXAMPLE_FALSE_POSITIVES:
        fs = detectors.detect(text, "example.log", MIN_CONF, {})
        examples.append({"label": label, "clean": len(fs) == 0,
                         "hits": [f.entity for f in fs]})

    recalled = [x for x in isolated if x["recalled"]]
    return {
        "rules_total": rules_total,
        "positive_total": len(POSITIVE),
        "recalled_isolated": len(recalled),
        "isolated": isolated,
        "full_merged": full_merged,
        "full_entity_ok": sum(1 for x in full_merged if x["entity_ok"]),
        "negative_total": len(NEGATIVE),
        "negative_clean": sum(1 for x in negatives if x["clean"]),
        "negatives": negatives,
        "control_total": len(POSITIVE_CONTROL),
        "control_kept": sum(1 for x in controls if x["kept"]),
        "controls": controls,
        "example_total": len(EXAMPLE_FALSE_POSITIVES),
        "example_clean": sum(1 for x in examples if x["clean"]),
        "examples": examples,
        "validation_dist": dict(Counter(x["validation"] for x in recalled)),
        "confidence_min": min((x["confidence"] for x in recalled), default=0),
        "confidence_max": max((x["confidence"] for x in recalled), default=0),
    }


def format_report(r: dict) -> str:
    out = [
        "=" * 68,
        "senscan 全量规则准确度 / 置信度通测报告",
        "=" * 68,
        f"规则总数 {r['rules_total']} | 正样本 {r['positive_total']} | "
        f"隔离召回 {r['recalled_isolated']}/{r['positive_total']} | "
        f"全规则集实体正确 {r['full_entity_ok']}/{r['positive_total']}",
        f"负样本 {r['negative_total']} | 零误报 {r['negative_clean']}/{r['negative_total']} | "
        f"示例语境误报 {r['example_clean']}/{r['example_total']} 清零 | "
        f"真阳性对照保留 {r['control_kept']}/{r['control_total']}",
        f"真阳性置信度区间 {r['confidence_min']:.2f} ~ {r['confidence_max']:.2f} | "
        f"验证状态分布 {r['validation_dist']}",
        "",
        "--- 隔离模式未召回（应为 0）---",
    ]
    miss = [x for x in r["isolated"] if not x["recalled"]]
    out += [f"  {x['rule_id']} (base={x['base_confidence']:.2f})" for x in miss] or ["  无"]
    out += ["", "--- 全规则集归并后实体不符（观测项，非缺陷）---"]
    diff = [x for x in r["full_merged"] if not x["entity_ok"]]
    out += [f"  {x['rule_id']}: 期望 {x['expected_entity']} → 实际 {x['entities']}" for x in diff] or ["  无"]
    out += ["", "--- 负样本误报（应为 0）---"]
    bad = [x for x in r["negatives"] if not x["clean"]]
    out += [f"  [{x['group']}] {x['label']}: {x['hits']}" for x in bad] or ["  无"]
    out += ["", "--- 示例语境误报（应为 0）---"]
    exbad = [x for x in r["examples"] if not x["clean"]]
    out += [f"  {x['label']}: {x['hits']}" for x in exbad] or ["  无"]
    out += ["", "--- 真阳性被误伤（应为 0）---"]
    hurt = [x for x in r["controls"] if not x["kept"]]
    out += [f"  {x['label']}: 期望 {x['entity']} 实际 {x['hits']}" for x in hurt] or ["  无"]
    out += ["", "--- 置信度校准异常 ---"]
    cal = [x for x in r["isolated"] if x["recalled"] and (
        (x["strong"] and x["validation"] != VALID_CHECKSUM)
        or (not x["strong"] and x["validation"] == VALID_CHECKSUM)
        or x["confidence"] < MIN_CONF
    )]
    out += [f"  {x['rule_id']}: validation={x['validation']} strong={x['strong']} conf={x['confidence']}" for x in cal] or ["  无"]
    out += ["=" * 68]
    return "\n".join(out)


# ---------------------------------------------------------------- 回归断言


class TestCorpusCompleteness(unittest.TestCase):
    def test_every_rule_has_positive_sample(self):
        ids = {r.id for r in RULES}
        self.assertEqual(set(POSITIVE), ids, "正样本语料必须覆盖全部规则")

    def test_no_real_credentials_in_corpus(self):
        """语料里不得混入 example.com（会被占位判定挡，且不是有效凭据域）。"""
        for rid, text in POSITIVE.items():
            self.assertNotIn("example.com", text, f"{rid} 正样本含示例域名")


class TestRecall(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = evaluate()

    def test_isolated_recall_is_complete(self):
        miss = [x["rule_id"] for x in self.r["isolated"] if not x["recalled"]]
        self.assertEqual(miss, [], f"隔离模式未召回: {miss}")

    def test_full_ruleset_entity_correct(self):
        """同值归并后实体必须正确（跨规则冲突消解不误归类）。"""
        bad = [(x["rule_id"], x["entities"]) for x in self.r["full_merged"] if not x["entity_ok"]]
        self.assertEqual(bad, [], f"全规则集实体不符: {bad}")

    def test_confidence_within_bounds(self):
        self.assertGreaterEqual(self.r["confidence_min"], MIN_CONF)
        self.assertLessEqual(self.r["confidence_max"], 0.97)


class TestNoFalsePositives(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = evaluate()

    def test_all_negatives_clean(self):
        bad = [(x["label"], x["hits"]) for x in self.r["negatives"] if not x["clean"]]
        self.assertEqual(bad, [], f"负样本误报: {bad}")

    def test_positive_controls_kept(self):
        bad = [(x["label"], x["hits"]) for x in self.r["controls"] if not x["kept"]]
        self.assertEqual(bad, [], f"真阳性被误伤: {bad}")

    def test_example_context_false_positives_clean(self):
        bad = [(x["label"], x["hits"]) for x in self.r["examples"] if not x["clean"]]
        self.assertEqual(bad, [], f"示例语境误报: {bad}")

    def test_negative_groups_all_present(self):
        """防误报分组不能退化（以后别把某类探针删掉）。"""
        groups = {x["group"] for x in self.r["negatives"]}
        self.assertTrue({
            "example-context", "placeholder", "sequential",
            "ui-phrase", "numeric", "hash-id", "misc",
        } <= groups)


class TestConfidenceCalibration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = evaluate()

    def test_strong_validators_mark_checksum(self):
        bad = [x["rule_id"] for x in self.r["isolated"]
               if x["recalled"] and x["strong"] and x["validation"] != VALID_CHECKSUM]
        self.assertEqual(bad, [], f"强校验规则未标 checksum: {bad}")

    def test_shape_only_never_claims_checksum(self):
        """仅形态过滤的规则不得冒充已校验（避免给误报背书）。"""
        bad = [x["rule_id"] for x in self.r["isolated"]
               if x["recalled"] and not x["strong"] and x["validation"] == VALID_CHECKSUM]
        self.assertEqual(bad, [], f"形态规则误标 checksum: {bad}")


class TestFalsePositiveUtilities(unittest.TestCase):
    """底层防误报判据的单元钉子（防止改 utils 时静默退化）。"""

    def test_template_open_is_placeholder(self):
        for v in ("${DB_PASSWORD", "{{db_password", "#{secret", "<% token"):
            self.assertTrue(U.looks_placeholder(v), v)

    def test_sequential_is_detected(self):
        for v in ("abcdefghijklmnopqrstuvwxyz0123456789",
                  "12345678901234567890123456789012",
                  "qwertyuiopasdfghjklzxcvbnm123456",
                  "fedcbazyxwvutsrqponmlkjihgfedcba"):
            self.assertTrue(U.is_sequential(v), v)

    def test_placeholder_phrase_is_detected(self):
        for v in ("PleaseEnterYourDeviceName", "EnterYourDeviceNameHere",
                  "YourDeviceNameGoesHere"):
            self.assertTrue(U.is_placeholder_phrase(v), v)

    def test_placeholder_segment_is_detected(self):
        """占位词写在值内部（带前缀/分隔符），前缀与 alpha 判据都够不着。"""
        for v in ("dt_YOUR_TOKEN_HERE", "CHANGE_ME", "your-secret-here"):
            self.assertTrue(U.has_placeholder_segment(v), v)
            self.assertTrue(U.looks_placeholder(v), v)
        # 单段占位词不足以判定，否则 my-token-2026 这类变量名会被误伤
        for v in ("my-token-2026", "gw-7f3a91", "user-here-01"):
            self.assertFalse(U.has_placeholder_segment(v), v)

    def test_real_values_not_flagged(self):
        """关键：真凭据形状的值绝不能被新判据判成占位/顺序/提示语。"""
        for v in ("13912345678", ID_CARD, IMEI,
                  "LTAI5tGnQp8xKv2mZw9rYb7c", "sk-proj-" + hs(40),
                  hs(32), "livingRoomSensor01", HEX64):
            self.assertFalse(U.looks_placeholder(v), v)

    def test_example_context_exempts_strong_evidence(self):
        """示例语境下，强校验命中的真凭据仍要保留。"""
        fs = detectors.detect("e.g. idcard: " + ID_CARD, "x", MIN_CONF, {})
        self.assertIn("ID_CARD", {f.entity for f in fs})
        fs2 = detectors.detect("For example: " + JWT, "x", MIN_CONF, {})
        self.assertIn("TOKEN", {f.entity for f in fs2})

    def test_example_context_penalty_counted_in_stats(self):
        stats: dict = {}
        detectors.detect("example: api_key = sk-" + hs(40), "x", MIN_CONF, stats)
        self.assertGreater(stats.get("suppressed_example", 0), 0)


if __name__ == "__main__":
    print(format_report(evaluate()))
