"""合规映射知识库：把检测实体对应到现行法条与数据分类。

本模块只做**线索归类**，不产出法律结论。设计上刻意守住三条准确性红线：

1. **效力分层**：法律（个保法/网安法/数安法）强制适用；GB/T 35273-2020、
   GB/T 39335-2020 是推荐性国家标准（GB/T），只是实务参照，不能写成法定义务。
2. **口径不混用**：PIPL 第 28 条「敏感个人信息」是法定概念，列举为
   生物识别/宗教信仰/特定身份/医疗健康/金融账户/行踪轨迹/不满十四周岁未成年人；
   GB/T 35273-2020 附录 B 表 B.1「个人敏感信息」范围更宽，另含个人电话号码、
   邮箱地址及口令、系统账号、网络身份标识等。二者**不得直接等同**，映射表对
   每个实体分别给出两套分类并显式写出差异。
3. **凭据不硬套个保法**：API Key、私钥、设备密钥等通常是组织资产，不是
   「与已识别或可识别的自然人有关的信息」（PIPL 第 4 条），适用的是网安法
   第 21/42 条、数安法第 27/29 条的安全保障与事件处置义务。

法条核实：2026-11-25 对照中国人大网、中国网信网法律全文，以及 TC260 /
国家标准全文公开系统的 GB/T 35273-2020 标准目次与条文。法条以申报或出具
报告时生效版本为准；不确定项标注「需人工复核」，信息缺口标注「待补充」。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

# ---------------------------------------------------------------- 声明

VERSION_NOTE = (
    "法条以申报或出具报告时生效版本为准；本知识库核实于 2026-11-25，"
    "依据个保法 / 网安法 / 数安法官方全文及 GB/T 35273-2020、GB/T 39335-2020。"
)

DISCLAIMER = (
    "线索归类，不构成正式法律意见，也不替代 PIA；数据定性与处置须由数据合规律师"
    "结合具体处理活动复核，「待补充」项须逐项补齐。"
)

LEVEL_NOTE = (
    "效力层级：法律 > 部门规章 > 推荐性国标（GB/T 仅作参照，非强制）；"
    "国标「个人敏感信息」宽于 PIPL 第 28 条法定敏感个人信息，不得直接等同。"
)

# 需要人工补齐、扫描器无法从文件判断的信息缺口（对齐 PIA Phase 1 / PIPL 55、56）
# 只列待确认事项，法条依据统一收敛到「法条目录」，避免每条重复挂一长串条号。
GAPS: tuple[str, ...] = (
    "处理目的、处理方式与合法性基础",
    "是否涉及委托处理 / 向第三方提供 / 公开披露 / 向境外提供",
    "是否利用个人信息进行自动化决策",
    "个人信息主体规模，是否包含不满十四周岁未成年人",
    "是否已发生或可能发生泄露、篡改、丢失，是否已履行通知与报告义务",
    "是否已开展 PIA，报告与处理记录是否留存满三年",
    "数据分类分级与重要数据认定情况",
)


@dataclass(frozen=True, slots=True)
class LegalRef:
    key: str
    label: str          # 展示用完整引用
    law: str
    article: str
    title: str
    gist: str           # 条文主旨（摘自主文，不改写含义）
    level: str          # 法律 / 部门规章 / 推荐性国家标准
    verification: str   # 联网核实（官方原文） / 标准目次核实 / 原文主旨对齐
    source: str


def _ref(key: str, law: str, article: str, title: str, gist: str,
         level: str = "法律", verification: str = "联网核实（官方原文）",
         source: str = "中国人大网") -> LegalRef:
    return LegalRef(key, f"《{law}》{article}", law, article, title, gist,
                    level, verification, source)


_STD_SRC = "TC260 / 国家标准全文公开系统"
_STD_V = "标准目次与条文核实"

REFS: dict[str, LegalRef] = {
    # ---- 个人信息保护法（中国人大网全文）----
    "PIPL-4": _ref("PIPL-4", "个人信息保护法", "第 4 条", "个人信息定义",
                   "个人信息是以电子或者其他方式记录的与已识别或者可识别的自然人有关的各种信息，不包括匿名化处理后的信息；处理包括收集、存储、使用、加工、传输、提供、公开、删除等。"),
    "PIPL-6": _ref("PIPL-6", "个人信息保护法", "第 6 条", "最小必要",
                   "处理个人信息应当具有明确、合理的目的，与处理目的直接相关，采取对个人权益影响最小的方式；收集应限于实现处理目的的最小范围。"),
    "PIPL-9": _ref("PIPL-9", "个人信息保护法", "第 9 条", "安全责任",
                   "个人信息处理者应当对其个人信息处理活动负责，并采取必要措施保障所处理的个人信息的安全。"),
    "PIPL-13": _ref("PIPL-13", "个人信息保护法", "第 13 条", "合法性基础",
                    "符合取得个人同意、订立履行合同所必需、履行法定职责或法定义务所必需等七类情形之一的，方可处理个人信息。"),
    "PIPL-17": _ref("PIPL-17", "个人信息保护法", "第 17 条", "处理前告知",
                    "处理前应以显著方式、清晰易懂的语言真实准确完整告知处理者名称、处理目的方式、个人信息种类、保存期限等事项。"),
    "PIPL-19": _ref("PIPL-19", "个人信息保护法", "第 19 条", "保存期限最短",
                    "除法律、行政法规另有规定外，个人信息的保存期限应当为实现处理目的所必要的最短时间。"),
    "PIPL-28": _ref("PIPL-28", "个人信息保护法", "第 28 条", "敏感个人信息定义与处理条件",
                    "敏感个人信息是一旦泄露或者非法使用，容易导致自然人的人格尊严受到侵害或者人身、财产安全受到危害的个人信息，包括生物识别、宗教信仰、特定身份、医疗健康、金融账户、行踪轨迹等信息，以及不满十四周岁未成年人的个人信息；只有在具有特定目的和充分必要性并采取严格保护措施的情形下方可处理。"),
    "PIPL-29": _ref("PIPL-29", "个人信息保护法", "第 29 条", "敏感个人信息单独同意",
                    "处理敏感个人信息应当取得个人的单独同意；法律、行政法规规定应取得书面同意的，从其规定。"),
    "PIPL-30": _ref("PIPL-30", "个人信息保护法", "第 30 条", "敏感个人信息额外告知",
                    "处理敏感个人信息的，还应向个人告知处理敏感个人信息的必要性以及对个人权益的影响。"),
    "PIPL-51": _ref("PIPL-51", "个人信息保护法", "第 51 条", "安全保护措施",
                    "应根据处理目的、方式、种类及对个人权益的影响和安全风险，采取制定内部管理制度、对个人信息实行分类管理、采取加密去标识化等安全技术措施、合理确定操作权限并定期培训、制定并组织实施个人信息安全事件应急预案等措施。"),
    "PIPL-54": _ref("PIPL-54", "个人信息保护法", "第 54 条", "定期合规审计",
                    "个人信息处理者应当定期对其处理个人信息遵守法律、行政法规的情况进行合规审计。"),
    "PIPL-55": _ref("PIPL-55", "个人信息保护法", "第 55 条", "个人信息保护影响评估触发情形",
                    "有下列情形之一的，应当事前进行个人信息保护影响评估并对处理情况进行记录：（一）处理敏感个人信息；（二）利用个人信息进行自动化决策；（三）委托处理个人信息、向其他个人信息处理者提供个人信息、公开个人信息；（四）向境外提供个人信息；（五）其他对个人权益有重大影响的个人信息处理活动。第（三）项为一项合并场景，不可拆成三类。"),
    "PIPL-56": _ref("PIPL-56", "个人信息保护法", "第 56 条", "影响评估内容与留存",
                    "评估内容包括处理目的方式是否合法正当必要、对个人权益的影响及安全风险、所采取保护措施是否合法有效并与风险程度相适应；评估报告和处理情况记录应当至少保存三年。"),
    "PIPL-57": _ref("PIPL-57", "个人信息保护法", "第 57 条", "安全事件补救与通知",
                    "发生或者可能发生个人信息泄露、篡改、丢失的，应立即采取补救措施，并通知履行个人信息保护职责的部门和个人；采取措施能有效避免危害的可不通知个人，监管部门认为可能造成危害的有权要求通知个人。"),
    "PIPL-66": _ref("PIPL-66", "个人信息保护法", "第 66 条", "法律责任",
                    "一般违法行为责令改正、警告、没收违法所得、拒不改正并处一百万元以下罚款；情节严重的由省级以上部门处五千万元以下或上一年度营业额百分之五以下罚款，并可责令暂停业务、吊销许可或营业执照。仅设「情节严重」一档加重处罚。"),
    # ---- 网络安全法（中国网信网全文）----
    "CSL-21": _ref("CSL-21", "网络安全法", "第 21 条", "网络安全等级保护",
                   "网络运营者应按等级保护制度履行安全保护义务，包括制定内部安全管理制度、采取防范网络攻击的技术措施、监测记录网络运行状态并留存相关网络日志不少于六个月、采取数据分类和重要数据备份及加密等措施。", source="中国网信网"),
    "CSL-40": _ref("CSL-40", "网络安全法", "第 40 条", "用户信息保密",
                   "网络运营者应当对其收集的用户信息严格保密，并建立健全用户信息保护制度。", source="中国网信网"),
    "CSL-42": _ref("CSL-42", "网络安全法", "第 42 条", "泄露防护与事件处置",
                   "网络运营者不得泄露、篡改、毁损其收集的个人信息；应采取技术措施和其他必要措施确保个人信息安全；发生或者可能发生个人信息泄露、毁损、丢失时，应立即采取补救措施，按规定及时告知用户并向有关主管部门报告。", source="中国网信网"),
    # ---- 数据安全法（中国网信网全文）----
    "DSL-21": _ref("DSL-21", "数据安全法", "第 21 条", "数据分类分级",
                   "国家建立数据分类分级保护制度，根据数据在经济社会发展中的重要程度以及一旦遭到篡改、破坏、泄露或非法获取利用对国家安全、公共利益或个人组织合法权益的危害程度，对数据实行分类分级保护。", source="中国网信网"),
    "DSL-27": _ref("DSL-27", "数据安全法", "第 27 条", "全流程数据安全管理",
                   "开展数据处理活动应依法建立健全全流程数据安全管理制度，组织数据安全教育培训，采取相应技术措施和其他必要措施保障数据安全；利用信息网络开展数据处理应在网络安全等级保护制度基础上履行上述义务。", source="中国网信网"),
    "DSL-29": _ref("DSL-29", "数据安全法", "第 29 条", "风险监测与事件报告",
                   "开展数据处理活动应加强风险监测，发现数据安全缺陷、漏洞等风险应立即采取补救措施；发生数据安全事件应立即采取处置措施，按规定及时告知用户并向有关主管部门报告。", source="中国网信网"),
    # ---- GB/T 35273-2020（推荐性国家标准）----
    "GB-3": _ref("GB-3", "信息安全技术 个人信息安全规范（GB/T 35273-2020）", "第 3 章", "术语和定义",
                 "个人信息、个人敏感信息、去标识化、匿名化等术语定义。", "推荐性国家标准", _STD_V, _STD_SRC),
    "GB-5.2": _ref("GB-5.2", "信息安全技术 个人信息安全规范（GB/T 35273-2020）", "5.2", "收集个人信息的最小必要",
                   "收集个人信息的类型、频率、数量应与实现产品或服务的业务功能直接相关。", "推荐性国家标准", _STD_V, _STD_SRC),
    "GB-6.1": _ref("GB-6.1", "信息安全技术 个人信息安全规范（GB/T 35273-2020）", "6.1", "个人信息存储时间最小化",
                   "保存期限应为实现目的所必需的最短时间；超出期限后应删除或匿名化处理。", "推荐性国家标准", _STD_V, _STD_SRC),
    "GB-6.2": _ref("GB-6.2", "信息安全技术 个人信息安全规范（GB/T 35273-2020）", "6.2", "去标识化处理",
                   "收集个人信息后宜立即进行去标识化处理，并将可用于恢复识别个人的信息与去标识化后的信息分开存储。", "推荐性国家标准", _STD_V, _STD_SRC),
    "GB-6.3": _ref("GB-6.3", "信息安全技术 个人信息安全规范（GB/T 35273-2020）", "6.3", "个人敏感信息的传输和存储",
                   "传输和存储个人敏感信息时，应采用加密等安全措施；个人生物识别信息应与个人身份信息分开存储；原则上不应存储原始个人生物识别信息。", "推荐性国家标准", _STD_V, _STD_SRC),
    "GB-7.1": _ref("GB-7.1", "信息安全技术 个人信息安全规范（GB/T 35273-2020）", "7.1", "个人信息访问控制措施",
                   "对被授权访问个人信息的人员建立最小授权策略，重要操作设置内部审批流程，安全管理人员、数据操作人员、审计人员角色分离。", "推荐性国家标准", _STD_V, _STD_SRC),
    "GB-7.2": _ref("GB-7.2", "信息安全技术 个人信息安全规范（GB/T 35273-2020）", "7.2", "个人信息的展示限制",
                   "涉及通过界面展示个人信息的，宜采取去标识化处理等措施，降低展示环节的泄露风险。", "推荐性国家标准", _STD_V, _STD_SRC),
    "GB-9.8": _ref("GB-9.8", "信息安全技术 个人信息安全规范（GB/T 35273-2020）", "9.8", "个人信息跨境传输",
                   "个人信息跨境传输应满足法律法规与标准要求。", "推荐性国家标准", _STD_V, _STD_SRC),
    "GB-10.1": _ref("GB-10.1", "信息安全技术 个人信息安全规范（GB/T 35273-2020）", "10.1", "个人信息安全事件应急处置和报告",
                    "应制定个人信息安全事件应急预案，发生安全事件时按应急预案处置并向主管部门报告。", "推荐性国家标准", _STD_V, _STD_SRC),
    "GB-10.2": _ref("GB-10.2", "信息安全技术 个人信息安全规范（GB/T 35273-2020）", "10.2", "安全事件告知",
                    "应及时将事件相关情况以邮件、信函、电话、推送通知等方式告知受影响的个人信息主体。", "推荐性国家标准", _STD_V, _STD_SRC),
    "GB-11.3": _ref("GB-11.3", "信息安全技术 个人信息安全规范（GB/T 35273-2020）", "11.3", "个人信息处理活动记录",
                    "宜建立、维护和更新个人信息处理活动记录，包括类型、数量、来源、处理目的、使用场景及委托处理、共享、转让、公开披露、是否涉及出境等情况。", "推荐性国家标准", _STD_V, _STD_SRC),
    "GB-11.4": _ref("GB-11.4", "信息安全技术 个人信息安全规范（GB/T 35273-2020）", "11.4", "开展个人信息安全影响评估",
                    "应建立个人信息安全影响评估制度；在产品或服务发布前、业务功能重大变化、法规有新要求、发生重大个人信息安全事件时应开展评估，形成报告并妥善留存。", "推荐性国家标准", _STD_V, _STD_SRC),
    "GB-11.5": _ref("GB-11.5", "信息安全技术 个人信息安全规范（GB/T 35273-2020）", "11.5", "数据安全能力",
                    "应建立适当的数据安全能力，落实必要的管理和技术措施，防止个人信息泄漏、损毁、丢失、篡改。", "推荐性国家标准", _STD_V, _STD_SRC),
    "GB-A1": _ref("GB-A1", "信息安全技术 个人信息安全规范（GB/T 35273-2020）", "附录 A 表 A.1", "个人信息示例（资料性附录）",
                  "个人基本资料含个人电话号码、电子邮件地址；个人常用设备信息含硬件序列号、设备 MAC 地址、唯一设备识别码（IMEI / Android ID / IDFA / SIM 卡 IMSI 信息等）；个人财产信息含银行账户、鉴别信息（口令）；网络身份标识信息含账号、IP 地址、个人数字证书。", "推荐性国家标准", _STD_V, _STD_SRC),
    "GB-B1": _ref("GB-B1", "信息安全技术 个人信息安全规范（GB/T 35273-2020）", "附录 B 表 B.1", "个人敏感信息判定与举例（资料性附录）",
                  "个人财产信息含银行账号、鉴别信息（口令）；个人身份信息含身份证、护照等；网络身份标识信息含系统账号、邮箱地址及与前述有关的密码、口令、口令保护答案、用户个人数字证书；其他信息含个人电话号码、行踪轨迹、精准定位信息等。范围宽于 PIPL 第 28 条法定敏感个人信息。", "推荐性国家标准", _STD_V, _STD_SRC),
    # ---- GB/T 39335-2020（推荐性国家标准，方法论）----
    "GB-39335": _ref("GB-39335", "信息安全技术 个人信息安全影响评估指南（GB/T 39335-2020）", "全文", "PIA 评估流程",
                     "评估准备、识别个人信息、分析影响与风险、评价保护措施、形成评估结论；2021-06-01 实施。", "推荐性国家标准", "原文主旨对齐（技能内置清单）", "data-pia-report 技能引用清单"),
    # ---- 部门规章 ----
    "MEA-5": _ref("MEA-5", "数据出境安全评估办法", "第 5 条", "申报前自评估",
                  "数据处理者向境外提供个人信息前申报安全评估，应事先开展数据出境风险自评估，个人信息保护影响评估是其中事项之一。", "部门规章", "原文主旨对齐（技能内置清单）", "data-pia-report 技能引用清单"),
    "SCC-6": _ref("SCC-6", "个人信息出境标准合同办法", "第 6 条", "订立标准合同前须履行 PIA",
                  "个人信息处理者向境外提供个人信息前，应当开展个人信息保护影响评估。", "部门规章", "原文主旨对齐（技能内置清单）", "data-pia-report 技能引用清单"),
}


# ---------------------------------------------------------------- 数据分类

DATA_CATEGORIES: dict[str, dict[str, str]] = {
    "pipl_sensitive": {
        "label": "法定敏感个人信息",
        "basis": "PIPL 第 28 条",
        "desc": "落入《个人信息保护法》第 28 条列举或定义，处理需特定目的、充分必要性、严格保护措施，适用单独同意与事前 PIA。",
    },
    "gb_sensitive": {
        "label": "国标口径个人敏感信息",
        "basis": "GB/T 35273-2020 附录 B 表 B.1",
        "desc": "推荐性国标列为个人敏感信息，但不在 PIPL 第 28 条法定列举内。合规定性以 PIPL 为准，国标可作从严管理参照，二者不得等同。",
    },
    "pi_general": {
        "label": "一般个人信息",
        "basis": "PIPL 第 4 条 / GB/T 35273-2020 附录 A 表 A.1",
        "desc": "可识别自然人但不属于法定敏感个人信息，适用告知、最小必要、分类管理与加密去标识化等一般义务。",
    },
    "device_identifier": {
        "label": "设备/网络标识",
        "basis": "GB/T 35273-2020 附录 A 表 A.1「个人常用设备信息」",
        "desc": "仅在与特定自然人关联、可识别个人时构成个人信息；单独的设备号不必然属于法定敏感个人信息。",
    },
    "credential": {
        "label": "组织凭据/密钥",
        "basis": "非个人信息（PIPL 第 4 条反向排除）",
        "desc": "通常是系统或组织资产，不是与自然人有关的信息；适用网络安全法、数据安全法的安全保障与事件处置义务，不硬套个人信息主体权利条款。",
    },
    "technical": {
        "label": "技术材料",
        "basis": "非个人信息",
        "desc": "公钥、证书指纹等一般可公开的技术材料，通常不构成个人信息；如与自然人绑定需结合场景判断。",
    },
    "unclassified": {
        "label": "未归类（需人工判定）",
        "basis": "自定义规则或未收录实体",
        "desc": "工具未收录该实体，禁止推定法条适用，须由合规人员人工判定。",
    },
}

PIA_LABELS = {
    "triggered": "明确触发（PIPL 第 55 条第（一）项）",
    "conditional": "需结合处理场景判断（第 55 条第（二）至（五）项）",
    "not_applicable": "非个人信息处理活动，不直接触发 PIPL 第 55 条",
}


@dataclass(frozen=True, slots=True)
class EntityCompliance:
    entity: str
    data_category: str
    pipl_class: str
    gb35273_class: str
    basis: str
    refs: tuple[str, ...]
    pia_trigger: str
    caveat: str = ""
    action: str = ""


def _ec(entity: str, cat: str, pipl: str, gb: str, basis: str,
        refs: tuple[str, ...], pia: str, caveat: str = "", action: str = "") -> EntityCompliance:
    return EntityCompliance(entity, cat, pipl, gb, basis, refs, pia, caveat, action)


_SENSITIVE_REFS = ("PIPL-28", "PIPL-29", "PIPL-30", "PIPL-51", "PIPL-55", "PIPL-56",
                   "GB-B1", "GB-6.3", "GB-7.2", "GB-11.4")
_PI_REFS = ("PIPL-4", "PIPL-6", "PIPL-51", "PIPL-57", "GB-A1", "GB-6.1", "GB-6.2", "GB-7.2")
_DEVICE_REFS = ("PIPL-4", "PIPL-6", "PIPL-51", "GB-A1", "GB-6.2", "GB-7.2", "GB-11.3")
_CRED_REFS = ("CSL-21", "CSL-40", "CSL-42", "DSL-27", "DSL-29", "GB-7.1", "GB-11.5", "GB-10.1")

_DIFF_NOTE = (
    "口径差异：PIPL 第 28 条未将该项列入法定敏感个人信息；GB/T 35273-2020 "
    "附录 B 表 B.1 将其列为个人敏感信息。后者为推荐性国标，不得据此直接认定法定敏感性。"
)
_ACCOUNT_NOTE = (
    "若该口令/令牌属于自然人账户凭据，GB/T 35273-2020 附录 B 表 B.1 将「鉴别信息（口令）」「系统账号及密码、口令」"
    "列为个人敏感信息，应按个人敏感信息从严处置；若仅为服务/配置口令，则属组织凭据。此判断须人工确认。"
)

ENTITY_MAP: dict[str, EntityCompliance] = {
    # ---- 法定敏感个人信息（PIPL 第 28 条）----
    "ID_CARD": _ec("ID_CARD", "pipl_sensitive", "敏感个人信息（特定身份）",
                   "个人敏感信息（个人身份信息：身份证）",
                   "PIPL 第 28 条「特定身份」；GB/T 35273-2020 附录 B 表 B.1「个人身份信息」明确列举身份证。",
                   _SENSITIVE_REFS, "triggered",
                   action="按敏感个人信息处置：核验单独同意与告知、最小化留存、加密或去标识化存储；若属正在处理的活动，事前开展 PIA 并留存报告满三年。"),
    "BANK_CARD": _ec("BANK_CARD", "pipl_sensitive", "敏感个人信息（金融账户）",
                     "个人敏感信息（个人财产信息：银行账号）",
                     "PIPL 第 28 条「金融账户」；GB/T 35273-2020 附录 B 表 B.1「个人财产信息」明确列举银行账号。",
                     _SENSITIVE_REFS, "triggered",
                     action="按敏感个人信息处置，重点核查支付与存储链路加密（GB/T 35273 6.3）、展示去标识化，并评估是否需事前 PIA。"),
    # ---- 国标口径敏感 / 法律口径一般（口径差异必须显式写出）----
    "PHONE": _ec("PHONE", "gb_sensitive", "一般个人信息（第 28 条未列举）",
                 "个人敏感信息（其他信息：个人电话号码）",
                 "PIPL 第 4 条个人信息；GB/T 35273-2020 附录 A 表 A.1「个人基本资料」列个人电话号码，附录 B 表 B.1「其他信息」亦列为个人敏感信息。",
                 _PI_REFS + ("GB-B1", "GB-6.3"), "conditional", _DIFF_NOTE,
                 action="原则上按一般个人信息落实告知、最小必要与加密去标识化；如企业采用国标从严口径，则按附录 B 加密传输存储（6.3）。"),
    "EMAIL": _ec("EMAIL", "gb_sensitive", "一般个人信息（第 28 条未列举）",
                 "个人敏感信息（网络身份标识信息：邮箱地址及口令）",
                 "PIPL 第 4 条个人信息；GB/T 35273-2020 附录 A 表 A.1 列电子邮件地址，附录 B 表 B.1 将邮箱地址及相关口令列入网络身份标识信息。",
                 _PI_REFS + ("GB-B1", "GB-6.3"), "conditional", _DIFF_NOTE,
                 action="核查日志中邮箱是否伴随口令或账号一并出现；如伴随，按附录 B 从严处置并核查独立存储与加密。"),
    # ---- 设备/网络标识 ----
    "IMEI": _ec("IMEI", "device_identifier", "一般个人信息（非法定敏感）", "个人信息（个人常用设备信息）",
                "GB/T 35273-2020 附录 A 表 A.1「个人常用设备信息」明确列举唯一设备识别码 IMEI。",
                _DEVICE_REFS, "conditional",
                "仅在与特定自然人关联、可识别个人时构成个人信息（PIPL 第 4 条）；单独设备号不落入 PIPL 第 28 条法定敏感列举。"),
    "IMSI": _ec("IMSI", "device_identifier", "一般个人信息（非法定敏感）", "个人信息（个人常用设备信息：SIM 卡 IMSI）",
                "GB/T 35273-2020 附录 A 表 A.1 明确列举「SIM 卡 IMSI 信息」。",
                _DEVICE_REFS, "conditional",
                "IMSI 可关联移动用户，是否构成个人信息需结合是否可识别特定自然人判断；不在 PIPL 第 28 条法定敏感列举内。"),
    "IDFA": _ec("IDFA", "device_identifier", "一般个人信息（非法定敏感）", "个人信息（个人常用设备信息：IDFA）",
                "GB/T 35273-2020 附录 A 表 A.1 明确列举 IDFA 等广告标识符。",
                _DEVICE_REFS, "conditional",
                "广告标识符可结合其他信息识别个人，宜按个人信息管理并落实去标识化；并非法定敏感个人信息。"),
    "OAID": _ec("OAID", "device_identifier", "一般个人信息（非法定敏感）", "个人信息（个人常用设备信息，同类）",
                "GB/T 35273-2020 附录 A 表 A.1 列举 Android ID / IDFA 等唯一设备识别码，OAID 属同类设备标识。",
                _DEVICE_REFS, "conditional",
                "OAID 为国内移动智能终端匿名设备标识符，是否可识别特定自然人需结合场景判断；不在附录 B 表 B.1 敏感举例内。"),
    "MAC": _ec("MAC", "device_identifier", "一般个人信息（非法定敏感）", "个人信息（个人常用设备信息：设备 MAC 地址）",
               "GB/T 35273-2020 附录 A 表 A.1 明确列举「设备 MAC 地址」。",
               _DEVICE_REFS, "conditional",
               "仅在与特定自然人关联时构成个人信息；不在 PIPL 第 28 条法定敏感列举内。"),
    "DEVICE_SN": _ec("DEVICE_SN", "device_identifier", "一般个人信息（非法定敏感）", "个人信息（个人常用设备信息：硬件序列号）",
                     "GB/T 35273-2020 附录 A 表 A.1 明确列举「硬件序列号」。",
                     _DEVICE_REFS, "conditional",
                     "硬件序列号在可关联到特定自然人时构成个人信息；非法定敏感个人信息。"),
    "ICCID": _ec("ICCID", "device_identifier", "一般个人信息（需结合场景判断）", "需结合场景判断",
                 "GB/T 35273-2020 附录 A 表 A.1 列举 SIM 卡 IMSI 等 SIM 相关信息，未逐字列举 ICCID。",
                 _DEVICE_REFS, "conditional",
                 "ICCID 为 SIM 卡集成电路卡识别码，是否构成个人信息取决于能否关联特定自然人；附录 A 未逐字列举，属需人工复核项。"),
    "LTK": _ec("LTK", "credential", "非个人信息（设备认证凭据）", "需结合场景判断",
               "蓝牙长期密钥（Long-Term Key）属链路层配对凭据，通常为设备资产；附录 B 表 B.1 将鉴别信息（口令）、用户个人数字证书列为个人敏感信息。",
               _CRED_REFS, "not_applicable",
               "若 LTK 与自然人设备绑定并可用于识别或仿冒个人设备，需按附录 B 从严判断；此判断须人工确认。"),
    "IOT_PRODUCT_KEY": _ec("IOT_PRODUCT_KEY", "device_identifier", "非个人信息（组织资产标识）", "需结合场景判断",
                           "IoT 产品密钥通常为产品维度标识，不直接关联自然人。",
                           _CRED_REFS, "not_applicable",
                           "若产品实例归属可识别特定个人（如家用设备绑定账号），可能构成个人信息，需结合处理活动判断。"),
    "IOT_DEVICE_NAME": _ec("IOT_DEVICE_NAME", "device_identifier", "一般个人信息（需结合场景判断）", "需结合场景判断",
                           "设备名称若含用户自定义信息或可关联账号，可能构成个人信息；GB/T 35273 附录 A 未逐字列举。",
                           _DEVICE_REFS, "conditional",
                           "设备名的个人信息属性取决于命名内容与可关联性，属需人工复核项。"),
    # ---- 组织凭据 / 技术材料 ----
    "API_KEY": _ec("API_KEY", "credential", "非个人信息（组织凭据）", "需结合场景判断",
                   "通常为服务账号凭据，不是「与已识别或可识别的自然人有关的信息」（PIPL 第 4 条）。",
                   _CRED_REFS, "not_applicable",
                   "若凭据绑定自然人账户（如个人开发者 PAT），可能构成附录 B 表 B.1「网络身份标识信息」，需人工确认。",
                   action="按凭据泄露处置：立即轮换并审计调用记录；核查等级保护、加密与访问控制（网安法 21/42、数安法 27/29）。"),
    "PRIVATE_KEY": _ec("PRIVATE_KEY", "credential", "非个人信息（组织密钥，需结合场景）", "需结合场景判断",
                       "服务器/服务私钥通常为组织资产；GB/T 35273 附录 B 表 B.1 将「用户个人数字证书」列为个人敏感信息。",
                       _CRED_REFS, "not_applicable",
                       "若为自然人持有的个人数字证书私钥，应按个人敏感信息从严处置；须人工区分。",
                       action="确认归属后轮换密钥、撤销证书，按安全事件评估是否触发通知与报告义务。"),
    "TOKEN": _ec("TOKEN", "credential", "非个人信息（访问令牌）", "需结合场景判断",
                 "访问令牌/JWT 通常为会话或系统凭据。", _CRED_REFS, "not_applicable", _ACCOUNT_NOTE),
    "SESSION_ID": _ec("SESSION_ID", "credential", "非个人信息（会话标识）", "需结合场景判断",
                      "会话标识可关联自然人账户，但本身为系统凭据。", _CRED_REFS, "not_applicable", _ACCOUNT_NOTE),
    "PASSWORD": _ec("PASSWORD", "credential", "非个人信息（需区分归属）", "需结合场景判断",
                    "配置/服务口令为组织凭据；用户账户口令属 GB/T 35273 附录 B 表 B.1「鉴别信息（口令）」。",
                    _CRED_REFS, "not_applicable", _ACCOUNT_NOTE),
    "OTP": _ec("OTP", "credential", "非个人信息（一次性口令）", "需结合场景判断",
               "一次性口令属鉴别信息，若关联自然人账户则按附录 B 从严。",
               _CRED_REFS, "not_applicable", _ACCOUNT_NOTE),
    "DB_CREDENTIAL": _ec("DB_CREDENTIAL", "credential", "非个人信息（组织凭据）", "非个人信息",
                         "数据库连接串凭据属组织资产。", _CRED_REFS, "not_applicable"),
    "RTSP_CRED": _ec("RTSP_CRED", "credential", "非个人信息（设备访问凭据）", "非个人信息",
                     "设备视频流访问凭据属组织资产。", _CRED_REFS, "not_applicable"),
    "OSS_SIGNED_URL": _ec("OSS_SIGNED_URL", "credential", "非个人信息（临时授权凭据）", "需结合场景判断",
                          "签名 URL 含临时访问授权，若指向个人信息文件则需同时评估数据暴露面。",
                          _CRED_REFS, "not_applicable",
                          "须人工确认签名 URL 指向的对象是否包含个人信息；工具无法判定。"),
    "IOT_DEVICE_SECRET": _ec("IOT_DEVICE_SECRET", "credential", "非个人信息（设备密钥）", "非个人信息",
                             "IoT 设备密钥属设备/组织资产；三元组齐备时可仿冒设备接入。",
                             _CRED_REFS, "not_applicable",
                             action="删日志无效，须在 IoT 平台作废并轮换密钥；同步核查设备身份链路安全。"),
    "PUBLIC_KEY": _ec("PUBLIC_KEY", "technical", "非个人信息（通常可公开）", "需结合场景判断",
                      "公钥本身一般可公开；附录 B 表 B.1 将「用户个人数字证书」列为个人敏感信息。",
                      ("CSL-21", "DSL-27", "GB-11.5"), "not_applicable",
                      "若公钥来自自然人个人数字证书并能关联到个人，需按附录 B 从严判断。"),
    "CERT_FINGERPRINT": _ec("CERT_FINGERPRINT", "technical", "非个人信息（技术指纹）", "非个人信息",
                            "证书指纹为技术摘要，通常不可识别自然人。",
                            ("CSL-21", "DSL-27", "GB-11.5"), "not_applicable"),
}

UNKNOWN = _ec(
    "*", "unclassified", "需人工判定", "需人工判定",
    "自定义规则或未收录实体，工具不推定法条适用。", (), "conditional",
    "该实体未收录于合规映射表，禁止自动套用条号；请由数据合规人员结合处理活动人工判定。",
)


# ---------------------------------------------------------------- 查询与输出


def for_entity(entity: str) -> EntityCompliance:
    return ENTITY_MAP.get(entity, UNKNOWN)


def ref_labels(keys: tuple[str, ...]) -> list[str]:
    return [REFS[k].label for k in keys if k in REFS]


def annotate(entity: str) -> dict[str, Any]:
    """实体级合规标签（不含值，天然满足脱敏要求）。

    这里只给「该类实体适用什么口径」，不判断某一条命中是否可信；逐条命中的
    可信度联动见 annotate_finding()。中性字段置为 unassessed，保证结构一致。
    """
    c = for_entity(entity)
    return {
        "data_category": c.data_category,
        "data_category_label": DATA_CATEGORIES[c.data_category]["label"],
        "pipl_class": c.pipl_class,
        "gb35273_class": c.gb35273_class,
        "basis": c.basis,
        "references": ref_labels(c.refs),
        "pia_trigger": c.pia_trigger,
        "pia_label": PIA_LABELS[c.pia_trigger],
        "caveat": c.caveat,
        "action": c.action,
        "needs_review": c.data_category == "unclassified" or "需人工" in c.pipl_class
                        or "需人工" in c.gb35273_class,
        "evidence_level": "unassessed",
        "evidence_label": EVIDENCE_LABELS["unassessed"],
        "review_status": "unassessed",
        "review_label": REVIEW_LABELS["unassessed"],
        "review_reasons": [],
        "confidence": None,
        "confidence_band": "unassessed",
        "example_context_penalized": False,
        "compliance_note": "",
    }


# ---------------------------------------------------------------- 命中可信度联动
#
# 合规结论的可靠性取决于「这条命中是不是真的」。示例语境降权、占位值、低置信度
# 的弱线索可能仍以低分留在结果里；若把它们直接计入「法定敏感个人信息」统计，
# 评审会把 README 里的示例身份证当成真实数据去做 PIA 定性。因此逐条命中额外给出
# 证据等级与复核状态，报告分「全量口径」与「确认口径」两套计数。
#
# 红线：这里只判断线索可靠性，**不改变**实体的法条归类；法条仍按实体给出，
# 弱线索只是标注「结论待复核、不计入确认数」，绝不因此改挂或臆造条号。

REVIEW_CONFIDENCE_FLOOR = 0.65   # 低于此值视为弱线索，归类结论待复核
HIGH_CONFIDENCE_FLOOR = 0.85

EVIDENCE_LABELS = {
    "verified": "已校验（结构/数学证据）",
    "corroborated": "有上下文佐证",
    "format_only": "仅格式匹配",
    "unassessed": "未评估",
}
REVIEW_LABELS = {
    "confirmed": "可直接进入定性",
    "needs_review": "待复核",
    "unassessed": "未评估",
}
_VALIDATION_EVIDENCE = {
    "checksum": "verified",
    "context": "corroborated",
    "format": "format_only",
}
# 与 detectors._score 写入 reasons 的文案保持一致，用于识别被防误报机制降权的命中
_WEAK_REASON_MARKERS = ("示例/占位语境", "疑似占位/脱敏值")

CONFIDENCE_NOTE = (
    f"确认口径只计入置信度 ≥ {REVIEW_CONFIDENCE_FLOOR:.2f}、无示例/占位语境降权、"
    "且实体已收录的命中；其余标注「待复核」，不计入法定敏感个人信息确认数。"
    "全量口径仍按实体归类统计，供线索盘点使用。两套口径都不是法律结论。"
)


def review_finding(f: Any) -> dict[str, Any]:
    """把单条命中的验证状态 / 置信度 / 降权理由翻译成合规复核结论（不含值）。"""
    entity = str(getattr(f, "entity", "") or "")
    validation = str(getattr(f, "validation", "format") or "format")
    confidence = float(getattr(f, "confidence", 0.0) or 0.0)
    reasons = tuple(getattr(f, "reasons", ()) or ())

    evidence = _VALIDATION_EVIDENCE.get(validation, "format_only")
    flags: list[str] = []
    example_hit = any(m in r for r in reasons for m in _WEAK_REASON_MARKERS)
    if example_hit:
        flags.append("示例/占位语境降权")
    if confidence < REVIEW_CONFIDENCE_FLOOR:
        flags.append(f"置信度 {confidence:.2f} 低于 {REVIEW_CONFIDENCE_FLOOR:.2f}")
    if for_entity(entity).data_category == "unclassified":
        flags.append("实体未收录，法条须人工判定")

    status = "needs_review" if flags else "confirmed"
    band = ("high" if confidence >= HIGH_CONFIDENCE_FLOOR
            else "medium" if confidence >= REVIEW_CONFIDENCE_FLOOR else "low")
    note = (
        "该命中为弱线索（" + "、".join(flags) + "），合规归类结论待复核，"
        "不计入法定敏感个人信息确认数；请先确认该值是否为真实数据。"
        if flags else "证据充分，可按本实体归类结论进入人工定性（仍非法律意见）。"
    )
    return {
        "evidence_level": evidence,
        "evidence_label": EVIDENCE_LABELS[evidence],
        "review_status": status,
        "review_label": REVIEW_LABELS[status],
        "review_reasons": flags,
        "confidence": round(confidence, 3),
        "confidence_band": band,
        "example_context_penalized": example_hit,
        "compliance_note": note,
    }


def annotate_finding(f: Any) -> dict[str, Any]:
    """逐条命中的合规标签：实体归类 + 该条命中的可信度联动。"""
    out = dict(annotate(str(getattr(f, "entity", "") or "")))
    rev = review_finding(f)
    out.update(rev)
    out["needs_review"] = bool(out["needs_review"]) or rev["review_status"] == "needs_review"
    return out


# ---------------------------------------------------------------- 按处理活动的 PIA 判定

# PIPL 第 55 条五项触发情形。第（三）项是一项合并场景，不得拆成三类
# （见 REFS["PIPL-55"]）。detectable=False 的项扫描器无法从文件判断，
# 一律输出「需人工确认」，不给法律结论。
PIA_ACTIVITIES: tuple[dict[str, Any], ...] = (
    {"key": "sensitive_pi", "item": "第（一）项", "activity": "处理敏感个人信息",
     "refs": ("PIPL-55", "PIPL-56", "PIPL-28"), "detectable": True},
    {"key": "automated_decision", "item": "第（二）项", "activity": "利用个人信息进行自动化决策",
     "refs": ("PIPL-55", "PIPL-56"), "detectable": False},
    {"key": "entrust_share_disclose", "item": "第（三）项",
     "activity": "委托处理个人信息、向其他个人信息处理者提供个人信息、公开个人信息（一项合并场景）",
     "refs": ("PIPL-55", "PIPL-56"), "detectable": False},
    {"key": "cross_border", "item": "第（四）项", "activity": "向境外提供个人信息",
     "refs": ("PIPL-55", "PIPL-56", "MEA-5", "SCC-6"), "detectable": False},
    {"key": "major_impact", "item": "第（五）项",
     "activity": "其他对个人权益有重大影响的个人信息处理活动",
     "refs": ("PIPL-55", "PIPL-56"), "detectable": False},
)

PIA_STATUS_LABELS = {
    "triggered": "确认命中敏感个人信息，需事前 PIA",
    "needs_review": "有线索但待复核",
    "not_detected": "本次未检出，不代表不存在",
    "needs_confirmation": "需人工确认处理活动",
}


def pia_assessment(sensitive_confirmed: int, sensitive_total: int,
                   assessed: bool = True) -> dict[str, Any]:
    """按处理活动输出 PIA 触发线索。只给线索，不代替 PIA 判定。"""
    if not assessed:
        first = "needs_confirmation"
        first_basis = ("本次未做逐条可信度评估，无法从命中数判断第（一）项是否触发；"
                       "须由合规人员结合处理活动确认。")
    elif sensitive_confirmed > 0:
        first = "triggered"
        first_basis = (f"确认口径下有 {sensitive_confirmed} 条落入 PIPL 第 28 条法定敏感个人信息，"
                       "若属正在处理的个人信息活动，第 55 条第（一）项要求事前 PIA。")
    elif sensitive_total > 0:
        first = "needs_review"
        first_basis = (f"全量口径有 {sensitive_total} 条法定敏感个人信息线索，但均标注待复核；"
                       "须先确认值真实性与处理活动，再判断是否触发。")
    else:
        first = "not_detected"
        first_basis = "本次未检出法定敏感个人信息线索；不排除未覆盖的载体或处理活动。"

    rows: list[dict[str, Any]] = []
    for a in PIA_ACTIVITIES:
        if a["detectable"]:
            status, basis = first, first_basis
            evidence = {"sensitive_confirmed": sensitive_confirmed,
                        "sensitive_total": sensitive_total}
        else:
            status = "needs_confirmation"
            basis = ("扫描器无法从文件判断该处理活动是否存在，须由合规人员结合业务场景确认；"
                     "确认存在则第 55 条要求事前 PIA。")
            evidence = {}
        rows.append({
            "key": a["key"], "item": a["item"], "activity": a["activity"],
            "status": status, "status_label": PIA_STATUS_LABELS[status],
            "basis": basis, "references": ref_labels(a["refs"]),
            "evidence": evidence,
        })
    return {
        "assessed": assessed,
        "note": ("按 PIPL 第 55 条五项触发情形逐项列示线索，不构成 PIA 结论；"
                 "第（三）项为一项合并场景，不可拆成三类。评估报告与处理记录"
                 "按第 56 条至少保存三年。出境路径另见数据出境安全评估办法第 5 条、"
                 "个人信息出境标准合同办法第 6 条。"),
        "activities": rows,
    }


def legal_catalog() -> list[dict[str, str]]:
    return [
        {"key": r.key, "label": r.label, "law": r.law, "article": r.article,
         "title": r.title, "gist": r.gist, "level": r.level,
         "verification": r.verification, "source": r.source}
        for r in REFS.values()
    ]


def build_payload(entities: list[str], findings: list[Any] | None = None) -> dict[str, Any]:
    """报告用可机读合规块。

    entities 为本次命中实体序列（可含重复）。传入 findings 时额外输出逐条命中的
    可信度联动、确认口径统计、覆盖度自检与按处理活动的 PIA 线索；不传时保持
    纯实体归类口径，向后兼容（旧报告、控制台、测试桩都走这条路径）。
    """
    if findings is not None:
        entities = [str(getattr(f, "entity", "") or "") for f in findings]

    by_cat: dict[str, int] = {}
    by_pia: dict[str, int] = {"triggered": 0, "conditional": 0, "not_applicable": 0}
    by_entity: dict[str, dict[str, Any]] = {}
    hits_by_entity: dict[str, int] = {}
    for e in entities:
        c = for_entity(e)
        by_cat[c.data_category] = by_cat.get(c.data_category, 0) + 1
        by_pia[c.pia_trigger] = by_pia.get(c.pia_trigger, 0) + 1
        hits_by_entity[e] = hits_by_entity.get(e, 0) + 1
        if e not in by_entity:
            by_entity[e] = annotate(e)

    reviewed = [review_finding(f) for f in findings] if findings is not None else []
    confirmed_by_cat: dict[str, int] = {}
    by_status = {"confirmed": 0, "needs_review": 0}
    by_evidence: dict[str, int] = {}
    by_band = {"high": 0, "medium": 0, "low": 0}
    confirmed_by_entity: dict[str, int] = {}
    pending_by_entity: dict[str, int] = {}
    example_count = 0
    low_conf_count = 0

    if findings is not None:
        for e, rev in zip(entities, reviewed):
            by_status[rev["review_status"]] += 1
            lvl = rev["evidence_level"]
            by_evidence[lvl] = by_evidence.get(lvl, 0) + 1
            by_band[rev["confidence_band"]] += 1
            if rev["example_context_penalized"]:
                example_count += 1
            if rev["confidence_band"] == "low":
                low_conf_count += 1
            if rev["review_status"] == "confirmed":
                cat = for_entity(e).data_category
                confirmed_by_cat[cat] = confirmed_by_cat.get(cat, 0) + 1
                confirmed_by_entity[e] = confirmed_by_entity.get(e, 0) + 1
            else:
                pending_by_entity[e] = pending_by_entity.get(e, 0) + 1

    # by_entity 补命中数：确认口径让「该实体有多少条能直接定性」可机读
    for e, block in by_entity.items():
        block["hits"] = hits_by_entity.get(e, 0)
        block["confirmed_hits"] = (confirmed_by_entity.get(e, 0)
                                   if findings is not None else None)
        block["review_pending_hits"] = (pending_by_entity.get(e, 0)
                                        if findings is not None else None)

    assessed = findings is not None
    pipl_all = by_cat.get("pipl_sensitive", 0)
    pipl_conf = confirmed_by_cat.get("pipl_sensitive", 0)
    gb_all = by_cat.get("gb_sensitive", 0)
    gb_conf = confirmed_by_cat.get("gb_sensitive", 0)

    # 覆盖度自检：本次命中实体是否都有归类 + 规则表实体是否全部收录
    from .rules import RULES  # 延迟导入，避免顶层循环
    rule_ents = {r.entity for r in RULES}
    unmapped_rule = sorted(rule_ents - set(ENTITY_MAP))
    unmapped_hits = sorted({e for e in entities if e not in ENTITY_MAP})
    coverage = {
        "note": "自检：命中实体是否都有法条归类，以及规则表实体是否全部收录于映射表；未收录项禁止推定法条适用。",
        "catalog_entity_total": len(ENTITY_MAP),
        "rule_entity_total": len(rule_ents),
        "rule_entities_unmapped": unmapped_rule,
        "hit_entity_total": len(hits_by_entity),
        "hit_entities_unmapped": unmapped_hits,
        "unmapped_hit_count": sum(hits_by_entity.get(e, 0) for e in unmapped_hits),
        "complete": not unmapped_rule and not unmapped_hits,
    }

    return {
        "version_note": VERSION_NOTE,
        "disclaimer": DISCLAIMER,
        "level_note": LEVEL_NOTE,
        "confidence_note": CONFIDENCE_NOTE,
        "legal_catalog": legal_catalog(),
        "data_categories": DATA_CATEGORIES,
        "pia_labels": PIA_LABELS,
        "summary": {
            "total": len(entities),
            "by_data_category": by_cat,
            "by_pia_trigger": by_pia,
            "pipl_sensitive_count": pipl_all,
            "gb_sensitive_count": gb_all,
            "credential_count": by_cat.get("credential", 0),
            "needs_review_count": sum(1 for v in by_entity.values() if v["needs_review"]),
            # 确认口径（未传 findings 时为 None，表示未评估）
            "review_assessed": assessed,
            "confirmed_total": by_status["confirmed"] if assessed else None,
            "pipl_sensitive_confirmed_count": pipl_conf if assessed else None,
            "gb_sensitive_confirmed_count": gb_conf if assessed else None,
            "confirmed_by_data_category": confirmed_by_cat if assessed else None,
            "review_pending_count": by_status["needs_review"] if assessed else None,
            "low_confidence_count": low_conf_count if assessed else None,
            "example_context_count": example_count if assessed else None,
        },
        "by_entity": by_entity,
        "review": {
            "confidence_floor": REVIEW_CONFIDENCE_FLOOR,
            "high_confidence_floor": HIGH_CONFIDENCE_FLOOR,
            "evidence_labels": EVIDENCE_LABELS,
            "review_labels": REVIEW_LABELS,
            "by_status": by_status if assessed else {"confirmed": None, "needs_review": None},
            "by_evidence_level": by_evidence if assessed else {},
            "by_confidence_band": by_band if assessed else {},
        },
        "coverage": coverage,
        "pia_assessment": pia_assessment(pipl_conf, pipl_all, assessed=assessed),
        "gaps": list(GAPS),
    }


__all__ = [
    "REFS", "DATA_CATEGORIES", "ENTITY_MAP", "PIA_LABELS", "GAPS",
    "VERSION_NOTE", "DISCLAIMER", "LEVEL_NOTE", "CONFIDENCE_NOTE",
    "REVIEW_CONFIDENCE_FLOOR", "HIGH_CONFIDENCE_FLOOR",
    "EVIDENCE_LABELS", "REVIEW_LABELS", "PIA_ACTIVITIES", "PIA_STATUS_LABELS",
    "for_entity", "annotate", "annotate_finding", "review_finding",
    "legal_catalog", "build_payload", "ref_labels", "pia_assessment",
]
