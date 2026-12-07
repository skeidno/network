use serde_json::Value;
use std::path::Path;

use crate::models::{
    AppConfig, RoutingRule, COMMON_CHINA_GROUP, COMMON_OVERSEAS_GROUP, DEFAULT_DIRECT_DOMAINS,
    DEFAULT_PROXY_DOMAINS, DEFAULT_PROXY_KEYWORDS, PROXY_DOMAINS_V11, PROXY_DOMAINS_V17_ADDED,
    PROXY_IPS_V18_ADDED,
};
use crate::paths::settings_path;

pub fn load() -> AppConfig {
    let path = settings_path();
    if !path.exists() {
        let config = AppConfig::default();
        save(&config);
        return config;
    }
    match std::fs::read_to_string(&path).and_then(|raw| {
        serde_json::from_str::<Value>(&raw)
            .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))
    }) {
        Ok(value) => {
            let stored_version = value.get("version").and_then(|v| v.as_i64()).unwrap_or(0);
            match serde_json::from_value::<AppConfig>(value) {
                Ok(mut config) => {
                    config.version = crate::models::CONFIG_VERSION;
                    config.mode = config.mode.to_uppercase();
                    config.default_target = config.default_target.to_uppercase();
                    // 映射列表是外部文本存下来的（settings.json 允许手改），读回来时
                    // 不该信任：非法条目、重复域名、超量的一次性清掉。
                    let raw_entries = std::mem::take(&mut config.local_dns);
                    let entries = crate::models::sanitize_local_dns_entries(raw_entries.clone());
                    let entries_changed = entries != raw_entries;
                    config.local_dns = entries;
                    // 半成品规则（缺匹配内容）渲染出来是 `DOMAIN-SUFFIX,,X`，mihomo 会
                    // 直接 fatal 退出，整个接管起不来。这里一次性清掉；历史上「添加规则」
                    // 写坏的空规则也靠这一步自愈，不用用户自己去列表里翻。
                    let raw_rules = std::mem::take(&mut config.rules);
                    let rules_before = raw_rules.len();
                    let rules: Vec<RoutingRule> = raw_rules
                        .into_iter()
                        .filter(RoutingRule::is_complete)
                        .collect();
                    let rules_changed = rules.len() != rules_before;
                    config.rules = rules;
                    // 迁移只在内存里改的话，每次启动都要重算一遍，配置文件里的
                    // 旧值也永远在那里；改了就落盘，让用户看到真实生效的值。
                    if migrate(&mut config, stored_version) || entries_changed || rules_changed {
                        save(&config);
                    }
                    config
                }
                Err(_) => {
                    quarantine(&path);
                    let config = AppConfig::default();
                    save(&config);
                    config
                }
            }
        }
        Err(_) => {
            quarantine(&path);
            let config = AppConfig::default();
            save(&config);
            config
        }
    }
}

/// 老配置文件里 `close_to_tray` 的一次性纠正。
///
/// v10 时把它统一改成了 false（关闭即退出），理由是「托盘图标被 Windows 11 收进
/// 溢出区、点不到」。那个结论是错的：托盘收不到消息的真实原因是通知走 SendMessage
/// 不进消息队列、且通知码在 lParam 低位字 —— 那两个 bug 已经修好了（见
/// [`crate::tray`]）。托盘现在能点能唤回，默认值也就回到托盘类程序该有的行为：
/// 关闭只收起界面，程序继续在后台跑。存量配置一并纠正，否则升级后行为没变化。
/// 返回是否真的改动了（决定是否要重新落盘）。
fn migrate(config: &mut AppConfig, stored_version: i64) -> bool {
    let mut changed = false;
    if stored_version < 11 {
        let before = config.close_to_tray;
        config.close_to_tray = AppConfig::default().close_to_tray;
        changed = config.close_to_tray != before;
    }
    if stored_version < 12 {
        changed = append_new_domains(config) || changed;
    }
    if stored_version < 14 {
        changed = append_china_group(config) || changed;
    }
    if stored_version < 15 {
        changed = prune_builtin_groups(config) || changed;
    }
    if stored_version < 16 {
        changed = append_proxy_keywords(config) || changed;
    }
    if stored_version < 17 {
        changed = append_domains(config, PROXY_DOMAINS_V17_ADDED) || changed;
    }
    if stored_version < 18 {
        changed = append_ip_cidrs(config, PROXY_IPS_V18_ADDED) || changed;
    }
    changed
}

/// 把「域名含 claude / anthropic 一律走海外」的关键字规则补进已有配置。
///
/// 内置组里那两条 `claude.ai` / `anthropic.com` 后缀规则，恰好也在
/// [`PROXY_DOMAINS_V11`] 快照里，所以 `append_new_domains` 的差集永远算不出
/// 「这是新增的」——老配置升级时补不进来。加上 AI 工具的 API / CDN 域名
/// 换得太勤，只补后缀也追不上。这里按关键字补一次，迁移只在版本升级时跑，
/// 用户之后手动删掉不会被塞回来。
fn append_proxy_keywords(config: &mut AppConfig) -> bool {
    let present: Vec<String> = config
        .rules
        .iter()
        .filter(|rule| rule.rule_type == "DOMAIN-KEYWORD")
        .map(|rule| crate::mihomo::normalize_rule_value(&rule.rule_type, &rule.value))
        .collect();
    // 去向必须跟着当前配置走：老配置里上游 Clash 常常是关掉的、整组海外规则都
    // 指向内置节点组。这里以前写死 "CLASH"，渲染成并不存在的 UPSTREAM-CLASH，
    // mihomo 读配置就 fatal 退出（实测「接管反复被取消」就是这么来的）。
    let target = config
        .rules
        .iter()
        .find(|rule| rule.group == COMMON_OVERSEAS_GROUP)
        .map(|rule| rule.target.clone())
        .filter(|target| !target.trim().is_empty())
        .unwrap_or_else(|| {
            if config.clash.enabled {
                "CLASH".into()
            } else {
                "BUILTIN".into()
            }
        });
    let added: Vec<RoutingRule> = DEFAULT_PROXY_KEYWORDS
        .iter()
        .filter(|(keyword, _)| !present.iter().any(|value| value == *keyword))
        .map(|(keyword, label)| RoutingRule {
            rule_type: "DOMAIN-KEYWORD".into(),
            value: (*keyword).into(),
            target: target.clone(),
            enabled: true,
            note: (*label).into(),
            ..Default::default()
        })
        .collect();
    if added.is_empty() {
        return false;
    }
    // 落到海外组之后、用户自定义规则之前：规则是有次序的，兜底不能压到
    // 用户自己配的精确规则前面。
    let position = config
        .rules
        .iter()
        .rposition(crate::portable::is_common_overseas_rule)
        .map(|index| index + 1)
        .unwrap_or(config.rules.len());
    let tail = config.rules.split_off(position);
    config.rules.extend(added);
    config.rules.extend(tail);
    true
}

/// 让内置组和用户看到的清单对齐：只留当前清单里还存在的域名。
///
/// 清单精简过一轮（只收常用站点，偏僻的不要）。但组里每条规则是写进配置文件的
/// 真实条目，光把常量改小，老配置里那一批偏僻域名照样在 —— 界面上还是几百条。
/// 这里按当前清单收一遍，只动两个内置组的成员，用户自己加的普通规则一概不碰。
///
/// 同理，用户往组里手加过的自定义域名也会被收掉：组本来就是内置清单的镜像，
/// 真有需要加的规则请走普通规则（或者用弹窗里的「恢复默认」把清单整组拿回来）。
fn prune_builtin_groups(config: &mut AppConfig) -> bool {
    let before = config.rules.len();
    config.rules.retain(|rule| match rule.group.as_str() {
        COMMON_CHINA_GROUP => DEFAULT_DIRECT_DOMAINS
            .iter()
            .any(|(domain, _)| *domain == rule.value),
        COMMON_OVERSEAS_GROUP => DEFAULT_PROXY_DOMAINS
            .iter()
            .any(|(domain, _)| *domain == rule.value),
        _ => true,
    });
    config.rules.len() != before
}

/// 给老配置补一组「常用国内站点」直连规则。
///
/// 只在版本升级时跑一次，所以用户之后把整组删掉不会被塞回来。
/// 已经存在的同名后缀一律跳过：用户自己配过的规则优先，不制造互相打架的重复项。
fn append_china_group(config: &mut AppConfig) -> bool {
    if config
        .rules
        .iter()
        .any(|rule| rule.group == COMMON_CHINA_GROUP)
    {
        return false;
    }
    let present: Vec<String> = config
        .rules
        .iter()
        .map(|rule| crate::mihomo::normalize_rule_value(&rule.rule_type, &rule.value))
        .collect();
    let added: Vec<RoutingRule> = DEFAULT_DIRECT_DOMAINS
        .iter()
        .filter(|(domain, _)| !present.iter().any(|value| value == *domain))
        .map(|(domain, label)| RoutingRule {
            rule_type: "DOMAIN-SUFFIX".into(),
            value: (*domain).into(),
            target: "DIRECT".into(),
            enabled: true,
            note: (*label).into(),
            group: COMMON_CHINA_GROUP.into(),
        })
        .collect();
    if added.is_empty() {
        return false;
    }
    // 插到海外组之前，让规则列表里「国内直连 → 海外代理」的次序一眼看得出来。
    let position = config
        .rules
        .iter()
        .position(|rule| crate::portable::is_common_overseas_rule(rule))
        .unwrap_or(config.rules.len());
    let tail = config.rules.split_off(position);
    config.rules.extend(added);
    config.rules.extend(tail);
    true
}

/// v12 的一次性迁移：按 [`PROXY_DOMAINS_V11`] 差集把当时扩充的域名补进来。
///
/// 之后的版本别再复用这个差集（会把用户删掉的旧条目一起塞回来），
/// 改用 [`append_domains`] + 按版本记增量的 `PROXY_DOMAINS_V*_ADDED`。
fn append_new_domains(config: &mut AppConfig) -> bool {
    let candidates: Vec<(&str, &str)> = DEFAULT_PROXY_DOMAINS
        .iter()
        .copied()
        .filter(|(domain, _)| !PROXY_DOMAINS_V11.contains(domain))
        .collect();
    append_domains(config, &candidates)
}

/// 把 `candidates` 里还缺的内置 IP/CIDR 补进海外组。
///
/// 与 [`append_domains`] 同一套迁移语义（沿用组内成员去向/开关、整组被删不重建、
/// 插在组内最后一条之后），区别只在 `rule_type` 用 `IP-CIDR`：`DOMAIN-SUFFIX` 对
/// 靠 IP 直连访问的目标不生效，所以 IP 规则必须单独记增量、单独追加。
fn append_ip_cidrs(config: &mut AppConfig, candidates: &[(&str, &str)]) -> bool {
    let mut insert_after: Option<usize> = None;
    let mut sample: Option<(String, bool)> = None;
    let mut present: Vec<String> = Vec::new();
    for (index, rule) in config.rules.iter().enumerate() {
        present.push(crate::mihomo::normalize_rule_value(
            &rule.rule_type,
            &rule.value,
        ));
        let in_group = rule.group == COMMON_OVERSEAS_GROUP
            || (rule.rule_type == "DOMAIN-SUFFIX"
                && PROXY_DOMAINS_V11
                    .iter()
                    .any(|domain| *domain == rule.value));
        if in_group {
            if sample.is_none() {
                sample = Some((rule.target.clone(), rule.enabled));
            }
            insert_after = Some(index + 1);
        }
    }
    let Some(position) = insert_after else {
        return false;
    };
    let (target, enabled) = sample.unwrap_or_else(|| ("CLASH".to_string(), true));
    let added: Vec<RoutingRule> = candidates
        .iter()
        .filter(|(cidr, _)| !present.iter().any(|value| value == *cidr))
        .map(|(cidr, label)| RoutingRule {
            rule_type: "IP-CIDR".into(),
            value: (*cidr).into(),
            target: target.clone(),
            enabled,
            note: (*label).into(),
            group: COMMON_OVERSEAS_GROUP.into(),
        })
        .collect();
    if added.is_empty() {
        return false;
    }
    let tail = config.rules.split_off(position);
    config.rules.extend(added);
    config.rules.extend(tail);
    true
}

/// 把 `candidates` 里还缺的内置域名补进海外组。
///
/// 整组都被删掉时不重建 —— 那多半是用户主动的选择。新条目沿用组内现有成员的
/// 去向和开关状态，不会出现「补齐后整组变成半启用」；插入位置在组内最后一条
/// 之后，保证这一组在规则列表里仍然挨在一起。
fn append_domains(config: &mut AppConfig, candidates: &[(&str, &str)]) -> bool {
    let mut insert_after: Option<usize> = None;
    let mut sample: Option<(String, bool)> = None;
    let mut present: Vec<String> = Vec::new();
    for (index, rule) in config.rules.iter().enumerate() {
        present.push(crate::mihomo::normalize_rule_value(
            &rule.rule_type,
            &rule.value,
        ));
        let in_group = rule.group == COMMON_OVERSEAS_GROUP
            || (rule.rule_type == "DOMAIN-SUFFIX"
                && PROXY_DOMAINS_V11
                    .iter()
                    .any(|domain| *domain == rule.value));
        if in_group {
            if sample.is_none() {
                sample = Some((rule.target.clone(), rule.enabled));
            }
            insert_after = Some(index + 1);
        }
    }
    let Some(position) = insert_after else {
        return false;
    };
    let (target, enabled) = sample.unwrap_or_else(|| ("CLASH".to_string(), true));
    let added: Vec<RoutingRule> = candidates
        .iter()
        .filter(|(domain, _)| !present.iter().any(|value| value == *domain))
        .map(|(domain, label)| RoutingRule {
            rule_type: "DOMAIN-SUFFIX".into(),
            value: (*domain).into(),
            target: target.clone(),
            enabled,
            note: (*label).into(),
            group: COMMON_OVERSEAS_GROUP.into(),
        })
        .collect();
    if added.is_empty() {
        return false;
    }
    let tail = config.rules.split_off(position);
    config.rules.extend(added);
    config.rules.extend(tail);
    true
}

fn quarantine(path: &Path) {
    let mut backup = path.to_path_buf();
    backup.set_extension("invalid.json");
    let _ = std::fs::rename(path, backup);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{default_routing_rules, DEFAULT_PROXY_DOMAINS};

    fn config_from(domains: &[&str]) -> AppConfig {
        let mut config = AppConfig::default();
        config.rules = domains
            .iter()
            .map(|domain| RoutingRule {
                rule_type: "DOMAIN-SUFFIX".into(),
                value: (*domain).into(),
                target: "CLASH".into(),
                enabled: true,
                note: String::new(),
                group: COMMON_OVERSEAS_GROUP.into(),
            })
            .collect();
        config
    }

    #[test]
    fn appends_domains_added_after_v11() {
        let mut config = config_from(PROXY_DOMAINS_V11);
        assert!(append_new_domains(&mut config));
        assert_eq!(config.rules.len(), DEFAULT_PROXY_DOMAINS.len());
        for domain in ["binance.com", "cdn-telegram.org", "telesco.pe"] {
            assert!(
                config.rules.iter().any(|rule| rule.value == domain),
                "补齐后应包含 {domain}"
            );
        }
    }

    #[test]
    fn new_entries_follow_the_group_target_and_switch() {
        let mut config = config_from(&PROXY_DOMAINS_V11[..2]);
        config.rules[0].target = "V2RAY".to_string();
        config.rules[0].enabled = false;
        assert!(append_new_domains(&mut config));
        let added = config.rules.last().expect("应该有补齐的规则");
        assert_eq!(added.target, "V2RAY");
        assert!(!added.enabled);
    }

    #[test]
    fn appends_after_the_group_keeps_custom_rules_last() {
        let mut config = config_from(PROXY_DOMAINS_V11);
        config.rules.push(RoutingRule {
            value: "example.com".into(),
            ..Default::default()
        });
        assert!(append_new_domains(&mut config));
        assert_eq!(
            config.rules.last().map(|rule| rule.value.as_str()),
            Some("example.com")
        );
    }

    #[test]
    fn does_not_restore_domains_the_user_deleted() {
        let mut config = config_from(PROXY_DOMAINS_V11);
        config.rules.retain(|rule| rule.value != "discord.com");
        assert!(append_new_domains(&mut config));
        assert!(!config.rules.iter().any(|rule| rule.value == "discord.com"));
    }

    #[test]
    fn does_not_rebuild_a_group_the_user_removed() {
        let mut config = AppConfig::default();
        config.rules = vec![RoutingRule {
            value: "example.com".into(),
            ..Default::default()
        }];
        assert!(!append_new_domains(&mut config));
        assert_eq!(config.rules.len(), 1);
    }

    #[test]
    fn china_group_defaults_go_direct() {
        let rules = default_routing_rules();
        let china: Vec<&RoutingRule> = rules
            .iter()
            .filter(|rule| rule.group == COMMON_CHINA_GROUP)
            .collect();
        assert_eq!(china.len(), DEFAULT_DIRECT_DOMAINS.len());
        assert!(
            china.iter().all(|rule| rule.target == "DIRECT"),
            "国内站点那一组必须整组直连"
        );
        for domain in ["weixin.qq.com", "taobao.com", "alipay.com", "feishu.cn"] {
            assert!(
                china.iter().any(|rule| domain.ends_with(&rule.value)),
                "清单里应能匹配 {domain}"
            );
        }
    }

    #[test]
    fn china_group_is_seeded_ahead_of_the_overseas_group() {
        let mut config = config_from(&DEFAULT_PROXY_DOMAINS[..3].iter().map(|(d, _)| *d).collect::<Vec<_>>());
        assert!(append_china_group(&mut config));
        let first_china = config
            .rules
            .iter()
            .position(|rule| rule.group == COMMON_CHINA_GROUP)
            .expect("应补出国内组");
        let first_overseas = config
            .rules
            .iter()
            .position(|rule| rule.group == COMMON_OVERSEAS_GROUP)
            .expect("海外组还在");
        assert!(
            first_china < first_overseas,
            "国内直连要先匹配，不能排在海外组后面"
        );
    }

    #[test]
    fn china_group_skips_domains_the_user_already_set() {
        let mut config = AppConfig::default();
        config.rules = vec![RoutingRule {
            rule_type: "DOMAIN-SUFFIX".into(),
            value: "baidu.com".into(),
            target: "CLASH".into(),
            enabled: true,
            note: "我自己配的".into(),
            group: String::new(),
        }];
        assert!(append_china_group(&mut config));
        let matched: Vec<&RoutingRule> = config
            .rules
            .iter()
            .filter(|rule| rule.value == "baidu.com")
            .collect();
        assert_eq!(
            matched.len(),
            1,
            "用户自己配过的域名不能被补一条互相打架的重复规则"
        );
        assert_eq!(matched[0].target, "CLASH");
    }

    #[test]
    fn china_group_is_not_seeded_twice() {
        let mut config = AppConfig::default();
        config.rules = default_routing_rules();
        assert!(!append_china_group(&mut config));
        assert_eq!(config.rules.len(), default_routing_rules().len());
    }

    #[test]
    fn prunes_domains_dropped_from_the_builtin_lists() {
        let mut config = AppConfig::default();
        config.rules = vec![
            RoutingRule {
                rule_type: "DOMAIN-SUFFIX".into(),
                value: "baidu.com".into(),
                target: "DIRECT".into(),
                enabled: true,
                note: "百度".into(),
                group: COMMON_CHINA_GROUP.into(),
            },
            RoutingRule {
                rule_type: "DOMAIN-SUFFIX".into(),
                value: "lianjia.com".into(),
                target: "DIRECT".into(),
                enabled: true,
                note: "链家".into(),
                group: COMMON_CHINA_GROUP.into(),
            },
            RoutingRule {
                rule_type: "DOMAIN-SUFFIX".into(),
                value: "discord.com".into(),
                target: "CLASH".into(),
                enabled: true,
                note: "Discord".into(),
                group: COMMON_OVERSEAS_GROUP.into(),
            },
            RoutingRule {
                rule_type: "DOMAIN-SUFFIX".into(),
                value: "iherb.com".into(),
                target: "CLASH".into(),
                enabled: true,
                note: "iHerb".into(),
                group: COMMON_OVERSEAS_GROUP.into(),
            },
        ];
        assert!(prune_builtin_groups(&mut config));
        let left: Vec<&str> = config.rules.iter().map(|rule| rule.value.as_str()).collect();
        assert_eq!(left, vec!["baidu.com", "discord.com"]);
    }

    #[test]
    fn pruning_never_touches_custom_rules() {
        let mut config = AppConfig::default();
        config.rules = vec![
            RoutingRule {
                value: "example.com".into(),
                ..Default::default()
            },
            RoutingRule {
                rule_type: "IP-CIDR".into(),
                value: "43.130.30.0/24".into(),
                target: "DIRECT".into(),
                note: "微信长连接".into(),
                ..Default::default()
            },
        ];
        assert!(!prune_builtin_groups(&mut config));
        assert_eq!(config.rules.len(), 2);
    }

    #[test]
    fn stays_unchanged_when_everything_is_already_there() {
        let mut config = AppConfig::default();
        config.rules = default_routing_rules();
        assert!(!append_new_domains(&mut config));
        assert_eq!(config.rules.len(), default_routing_rules().len());
    }

    #[test]
    fn ai_keywords_seed_into_old_configs() {
        // 关键回归：claude.ai / anthropic.com 在 PROXY_DOMAINS_V11 快照里，
        // append_new_domains 的差集算不出它们是「新增」，老配置永远补不到；
        // 关键字迁移必须独立把它们（以及 API/CDN 子域）兜住。
        let mut config = config_from(PROXY_DOMAINS_V11);
        assert!(append_proxy_keywords(&mut config));
        assert!(!append_proxy_keywords(&mut config), "重复迁移不能加两遍");
        for keyword in ["claude", "anthropic"] {
            let hits: Vec<&RoutingRule> = config
                .rules
                .iter()
                .filter(|rule| rule.rule_type == "DOMAIN-KEYWORD" && rule.value == keyword)
                .collect();
            assert_eq!(hits.len(), 1, "{keyword} 应有且仅有一条兜底规则");
            assert_eq!(hits[0].target, "CLASH");
            assert!(hits[0].group.is_empty(), "兜底规则不能混进内置组");
        }
        for domain in [
            "api.anthropic.com",
            "console.anthropic.com",
            "claudeusercontent.com",
            "claude.com",
        ] {
            assert!(
                DEFAULT_PROXY_KEYWORDS
                    .iter()
                    .any(|(keyword, _)| domain.contains(keyword)),
                "{domain} 必须被某个关键字命中"
            );
        }
    }

    #[test]
    fn ai_keywords_follow_the_overseas_group_target() {
        // 用户关掉了上游 Clash、整组海外规则都改走内置节点。迁移写死 "CLASH"
        // 会渲染出不存在的 UPSTREAM-CLASH，mihomo 直接 fatal（接管反复被取消）。
        let mut config = config_from(&PROXY_DOMAINS_V11[..3]);
        for rule in &mut config.rules {
            rule.target = "BUILTIN".into();
        }
        config.clash.enabled = false;
        assert!(append_proxy_keywords(&mut config));
        for keyword in ["claude", "anthropic"] {
            let hit = config
                .rules
                .iter()
                .find(|rule| rule.rule_type == "DOMAIN-KEYWORD" && rule.value == keyword)
                .expect("关键字规则应被补进");
            assert_eq!(
                hit.target, "BUILTIN",
                "不能写死 CLASH 渲染出不存在的 UPSTREAM-CLASH"
            );
        }
    }

    #[test]
    fn ai_keyword_migration_keeps_user_rules_last() {
        let mut config = config_from(&PROXY_DOMAINS_V11[..3]);
        config.rules.push(RoutingRule {
            value: "my-rule.example".into(),
            ..Default::default()
        });
        assert!(append_proxy_keywords(&mut config));
        assert_eq!(
            config.rules.last().map(|rule| rule.value.as_str()),
            Some("my-rule.example"),
            "兜底不能压到用户自定义规则前面"
        );
    }

    #[test]
    fn azure_openai_is_in_fresh_default_rules() {
        let rules = default_routing_rules();
        let hit = rules
            .iter()
            .find(|rule| rule.value == "openai.azure.com")
            .expect("新配置必须内置 Azure OpenAI 后缀");
        assert_eq!(hit.rule_type, "DOMAIN-SUFFIX");
        assert_eq!(hit.target, "CLASH");
        assert_eq!(hit.group, COMMON_OVERSEAS_GROUP);
    }

    #[test]
    fn v17_migration_seeds_azure_openai_once() {
        // 模拟 v16 老配置：默认规则齐全，唯独还没有本次新增的 Azure OpenAI。
        let mut config = AppConfig::default();
        config.rules = default_routing_rules()
            .into_iter()
            .filter(|rule| rule.value != "openai.azure.com")
            .collect();
        config.version = 16;

        assert!(migrate(&mut config, 16), "v16 升级必须补上新域名");
        let hits: Vec<&RoutingRule> = config
            .rules
            .iter()
            .filter(|rule| rule.value == "openai.azure.com")
            .collect();
        assert_eq!(hits.len(), 1, "只补一条，不能重复");
        assert_eq!(hits[0].group, COMMON_OVERSEAS_GROUP);
        assert_eq!(hits[0].target, "CLASH");
        assert!(hits[0].enabled, "补齐后不能变成半启用");
        assert!(!migrate(&mut config, 17), "重复迁移不能加两遍");
    }

    #[test]
    fn v17_migration_leaves_user_deleted_domains_alone() {
        // 不用 V11 差集的原因：那个差集会把用户手动删掉的旧域名一起塞回来。
        let mut config = AppConfig::default();
        config.rules = default_routing_rules()
            .into_iter()
            .filter(|rule| rule.value != "openai.azure.com" && rule.value != "cursor.com")
            .collect();
        config.version = 16;

        assert!(migrate(&mut config, 16));
        assert!(
            !config.rules.iter().any(|rule| rule.value == "cursor.com"),
            "用户之前删掉的旧域名不能被 v17 迁移塞回来"
        );
        assert!(config
            .rules
            .iter()
            .any(|rule| rule.value == "openai.azure.com"));
    }

    #[test]
    fn v18_migration_seeds_ip_cidr_once() {
        // 模拟 v17 老配置：默认规则齐全，唯独还没有本次新增的服务器 IP。
        let mut config = AppConfig::default();
        config.rules = default_routing_rules();
        config.version = 17;

        assert!(migrate(&mut config, 17), "v17 升级必须补上新 IP 规则");
        let hits: Vec<&RoutingRule> = config
            .rules
            .iter()
            .filter(|rule| rule.value == "198.12.77.187/32")
            .collect();
        assert_eq!(hits.len(), 1, "只补一条，不能重复");
        assert_eq!(hits[0].rule_type, "IP-CIDR");
        assert_eq!(hits[0].group, COMMON_OVERSEAS_GROUP);
        assert_eq!(hits[0].target, "CLASH");
        assert!(hits[0].enabled, "补齐后不能变成半启用");
        assert!(!migrate(&mut config, 18), "重复迁移不能加两遍");
    }

    #[test]
    fn v18_migration_leaves_user_deleted_ip_alone() {
        // 用户删掉过这条 IP 规则，v18 迁移不能再塞回来。
        let mut config = AppConfig::default();
        config.rules = default_routing_rules();
        config.version = 17;

        // 模拟用户已删除：默认规则里本就没有这条，直接跑迁移会补进来；
        // 要验证「删掉后不被塞回」得先补进再删，覆盖真实顺序。
        assert!(migrate(&mut config, 17));
        config.rules.retain(|rule| rule.value != "198.12.77.187/32");
        config.version = 18;

        assert!(!migrate(&mut config, 18), "已到 v18 且被用户删除，不能再塞回");
        assert!(
            !config
                .rules
                .iter()
                .any(|rule| rule.value == "198.12.77.187/32")
        );
    }
}

pub fn save(config: &AppConfig) {
    let path = settings_path();
    let temporary = path.with_extension("tmp");
    let payload = serde_json::to_string_pretty(config).unwrap_or_else(|_| "{}".into());
    let _ = std::fs::create_dir_all(path.parent().unwrap_or_else(|| Path::new(".")));
    if std::fs::write(&temporary, format!("{payload}\n")).is_ok() {
        let _ = std::fs::rename(&temporary, &path);
    }
}
