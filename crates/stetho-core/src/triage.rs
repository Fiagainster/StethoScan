//! 分诊：交叉印证、去重、排序。

use crate::model::Finding;

pub fn apply(mut findings: Vec<Finding>) -> Vec<Finding> {
    let has = |list: &[Finding], prefix: &str| list.iter().any(|f| f.id.starts_with(prefix));

    let lsb_hit = has(&findings, "img.lsb_hit")
        || has(&findings, "img.stride_hit")
        || has(&findings, "img.pit_hit")
        || has(&findings, "img.pvd_hit")
        || has(&findings, "img.emd_hit");
    let plane = has(&findings, "img.plane_structure");
    let embedded = has(&findings, "file.embedded_sig");

    for f in findings.iter_mut() {
        // 算法命中 + 统计异常，两条独立证据互相印证，可以抬高置信度
        if f.id.starts_with("img.lsb_chisq") && lsb_hit && plane {
            f.confidence = 0.9;
            f.detail.push_str("（已与位平面结构、算法盲扫交叉印证）");
        }
        if f.id.starts_with("img.plane_structure") && lsb_hit {
            f.confidence = 0.95;
        }
        // 结构层互证：有尾随 + 有内嵌签名
        if f.id == "file.trailing" && embedded {
            f.confidence = f.confidence.max(0.98);
        }
        f.score = f.severity.weight() * f.confidence;
    }

    // 已经认出具体算法时，异常层的「这里不对劲」不再单独占一条：
    // 异常是线索，命中是结论，同一件事说两遍只会稀释报告。
    if lsb_hit {
        let before = findings.len();
        findings.retain(|f| !f.id.starts_with("img.anomaly_"));
        if findings.len() != before {
            if let Some(hit) = findings.iter_mut().find(|f| f.id.contains("_hit")) {
                hit.detail.push_str("（像素层另有统计异常，已并入这一条）");
            }
        }
    }

    // 去重：同一 title 只留分数最高的
    findings.sort_by(|a, b| {
        b.score
            .partial_cmp(&a.score)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    let mut seen = std::collections::HashSet::new();
    findings.retain(|f| seen.insert(f.title.clone()));
    findings
}
