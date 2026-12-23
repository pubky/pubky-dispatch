//! Scopes and Dispatch permissions (Dispatch spec 3.2, 3.3; Dispatch wire 3.1).
//!
//! The Dispatch knows no scope names: a scope is a protocol's string, and the Dispatch applies
//! only one generic rule to it, a name or a name and a sub-scope, `name:<sub>`, with one rule
//! of hierarchy, holding `name` covers every `name:<sub>`. A protocol may bound its scopes
//! further; those bounds are its own verifiers' and don't live here.
//!
//! The Dispatch permissions are the Dispatch's own: a certificate lists them, and the Dispatch
//! enforces exactly that list, never deriving permissions from scopes.

use std::collections::BTreeSet;

use crate::error::{Result, invalid};

/// The most scopes one certificate holds (Dispatch wire 3.1, "Scope names").
pub const MAX_SCOPES: usize = 32;

/// The longest scope name, and the longest sub-scope, in characters (Dispatch wire 3.1).
pub const MAX_SCOPE_PART: usize = 32;

/// Whether `text` is a scope name: 1 to 32 characters of `a-z`, `0-9`, `_` and `-`, starting
/// with a letter or digit (Dispatch spec 3.3).
pub fn is_name(text: &str) -> bool {
    is_part(text, true)
}

/// Whether `text` is a sub-scope: 1 to 32 characters of `a-z`, `0-9` and `-`, starting with a
/// letter or digit (Dispatch spec 3.3).
pub fn is_sub(text: &str) -> bool {
    is_part(text, false)
}

fn is_part(text: &str, underscore: bool) -> bool {
    let bytes = text.as_bytes();
    let allowed = |b: &u8| {
        b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || (underscore && *b == b'_')
    };
    (1..=MAX_SCOPE_PART).contains(&bytes.len())
        && bytes.iter().all(allowed)
        && bytes
            .first()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

/// The longest protocol name, in characters (Dispatch wire 3.1 "Scope roots").
pub const MAX_PROTOCOL_NAME: usize = 32;

/// Whether `name` is a protocol name: 1 to 32 characters of `a-z` and `0-9`, starting with a
/// letter, so that no protocol's root is another's (Dispatch wire 3.1 "Scope roots").
pub fn is_protocol_name(name: &str) -> bool {
    (1..=MAX_PROTOCOL_NAME).contains(&name.len())
        && name.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

/// Whether the protocol `name` owns the root `root`: its name, or its name followed by `_`
/// or `-` and more characters (Dispatch wire 3.1 "Scope roots"). A scope's root is its name,
/// the part before any `:`; a message kind's is its prefix, the part before its first `.`
/// (Dispatch wire 5.1).
pub fn owns_root(name: &str, root: &str) -> bool {
    root == name
        || root
            .strip_prefix(name)
            .is_some_and(|rest| rest.len() > 1 && (rest.starts_with('_') || rest.starts_with('-')))
}

/// A scope split into its name and sub-scope: `name` is `(name, None)` and `name:<sub>` is
/// `(name, Some(sub))`, split at the first `:`. `None` for a string that is neither (Dispatch
/// spec 3.3).
pub fn split(scope: &str) -> Option<(&str, Option<&str>)> {
    match scope.split_once(':') {
        None => is_name(scope).then_some((scope, None)),
        Some((name, sub)) => (is_name(name) && is_sub(sub)).then_some((name, Some(sub))),
    }
}

/// Whether `scope` follows the scope rule: a name, or `name:<sub>` (Dispatch spec 3.3).
pub fn is_scope(scope: &str) -> bool {
    split(scope).is_some()
}

/// The parent name of a sub-scope `name:<sub>`; `None` for a name or a string that isn't a
/// scope.
pub fn parent(scope: &str) -> Option<&str> {
    match split(scope)? {
        (name, Some(_)) => Some(name),
        (_, None) => None,
    }
}

/// Check a certificate's scopes against the scope rule (Dispatch spec 3.3, Dispatch wire 3.1):
/// at most 32, each a name or `name:<sub>`, each once, and never a name beside one of its own
/// sub-scopes, which it covers.
///
/// Every reader applies this rule, the Dispatch included; a protocol's own bounds come on top.
///
/// # Errors
///
/// [`crate::Error::Invalid`] naming the part of the rule that failed. The message never
/// repeats a scope, which is the refused document's text.
pub fn check_scopes(scopes: &[String]) -> Result<()> {
    if scopes.len() > MAX_SCOPES {
        return invalid("Dispatch wire 3.1: scopes: more than 32 scopes");
    }
    for (i, scope) in scopes.iter().enumerate() {
        if !is_scope(scope) {
            return invalid("Dispatch wire 3.1: scopes: a scope that isn't a name or name:<sub>");
        }
        if scopes.iter().take(i).any(|earlier| earlier == scope) {
            return invalid("Dispatch wire 3.1: scopes: a scope listed twice");
        }
        if let Some(name) = parent(scope)
            && scopes.iter().any(|other| other == name)
        {
            return invalid(
                "Dispatch wire 3.1: scopes: a name beside one of its sub-scopes, which it covers",
            );
        }
    }
    Ok(())
}

/// Whether the scopes `held` hold `scope`: by equal strings, or by its parent name, since
/// holding `name` covers every `name:<sub>` (Dispatch wire 3.1, "Scope names").
///
/// This is the one rule of hierarchy among scopes. The Dispatch applies it to shared record
/// policies, and apps to the scope keys they hold. A sub-scope covers nothing but itself.
pub fn holds(held: &[String], scope: &str) -> bool {
    held.iter().any(|h| h == scope) || parent(scope).is_some_and(|p| held.iter().any(|h| h == p))
}

/// A Dispatch permission (Dispatch spec 3.2). The variants are in the fixed order a certificate
/// lists them in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Permission {
    /// `claims.read`: read claims, and see claim entries in the feed.
    ClaimsRead,
    /// `claims.write`: write claim entries.
    ClaimsWrite,
    /// `lists.read`: read the peer and deny lists.
    ListsRead,
    /// `lists.manage`: change kept peers and the deny list, remove reply grants, and
    /// restore the lists after a provider loss.
    ListsManage,
    /// `reply.add`: grant reply access and register invitations.
    ReplyAdd,
}

impl Permission {
    /// Every Dispatch permission, in the fixed order (Dispatch wire 3.1).
    pub const ALL: [Permission; 5] = [
        Permission::ClaimsRead,
        Permission::ClaimsWrite,
        Permission::ListsRead,
        Permission::ListsManage,
        Permission::ReplyAdd,
    ];

    /// The permission's name, as a certificate carries it.
    pub fn as_str(self) -> &'static str {
        match self {
            Permission::ClaimsRead => "claims.read",
            Permission::ClaimsWrite => "claims.write",
            Permission::ListsRead => "lists.read",
            Permission::ListsManage => "lists.manage",
            Permission::ReplyAdd => "reply.add",
        }
    }

    /// The permission of a name; `None` for a name the Dispatch doesn't define.
    pub fn from_name(name: &str) -> Option<Permission> {
        Permission::ALL.into_iter().find(|p| p.as_str() == name)
    }
}

impl std::fmt::Display for Permission {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Read a certificate's `permissions` and return the Dispatch permissions it holds (Dispatch
/// wire 3.1, "Dispatch permissions"): each name once, and the Dispatch permissions in the fixed
/// order. Any subset in that order is well formed, the empty list included.
///
/// A name this version doesn't know, which a later version may define, is left out of the
/// result: it grants nothing here. It may stand anywhere in the list, since its place in a
/// later order can't be judged. [`check_issued_permissions`] is the rule for a list that is
/// about to be signed.
///
/// # Errors
///
/// [`crate::Error::Invalid`] for a name twice, known or not, or Dispatch permissions out of the
/// fixed order. Every reader refuses such a list, the Dispatch included. The message never
/// repeats a name, which is the refused document's text.
pub fn check_permissions(names: &[String]) -> Result<Vec<Permission>> {
    let mut out: Vec<Permission> = Vec::with_capacity(Permission::ALL.len());
    let mut seen = BTreeSet::new();
    for name in names {
        if !seen.insert(name.as_str()) {
            return invalid("Dispatch wire 3.1: permissions: a name listed twice");
        }
        let Some(permission) = Permission::from_name(name) else {
            continue;
        };
        if out.last().is_some_and(|last| *last > permission) {
            return invalid("Dispatch wire 3.1: permissions: not in the fixed order");
        }
        out.push(permission);
    }
    Ok(out)
}

/// Check the `permissions` of a certificate about to be signed (Dispatch wire 3.1): as
/// [`check_permissions`], and no name but the Dispatch permissions. A signer never issues a
/// name it doesn't know.
///
/// # Errors
///
/// [`crate::Error::Invalid`] naming the part of the rule that failed.
pub fn check_issued_permissions(names: &[String]) -> Result<Vec<Permission>> {
    if names
        .iter()
        .any(|name| Permission::from_name(name).is_none())
    {
        return invalid("Dispatch wire 3.1: permissions: a name that isn't a Dispatch permission");
    }
    check_permissions(names)
}

/// The names of `permissions`, as a certificate lists them.
pub fn permission_names(permissions: &[Permission]) -> Vec<String> {
    permissions.iter().map(|p| p.as_str().to_owned()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn owned(scopes: &[&str]) -> Vec<String> {
        scopes.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn test_protocol_names_own_their_roots() {
        assert!(is_protocol_name("tasks"));
        assert!(is_protocol_name(&"a".repeat(MAX_PROTOCOL_NAME)));
        for bad in ["", "9chat", "chat_x", "chat-x", "chat.x", "Chat"] {
            assert!(!is_protocol_name(bad), "{bad}");
        }
        assert!(!is_protocol_name(&"a".repeat(MAX_PROTOCOL_NAME + 1)));
        for root in ["chat", "chat_read", "chat-x"] {
            assert!(owns_root("chat", root), "{root}");
        }
        for root in ["chats", "chat_", "chat-", "cha", "tasks", "xchat"] {
            assert!(!owns_root("chat", root), "{root}");
        }
    }

    #[test]
    fn test_scope_names_follow_the_character_rules() {
        let long = "a".repeat(32);
        let too_long = "a".repeat(33);
        for ok in ["a", "scope-a", "scope_b", "0x", long.as_str()] {
            assert!(is_name(ok), "{ok}");
        }
        for bad in ["", "-a", "_a", "Scope", "a.b", "a b", too_long.as_str()] {
            assert!(!is_name(bad), "{bad}");
        }
        assert!(is_sub("sub-1"));
        assert!(!is_sub("sub_1"), "no underscore in a sub-scope");
        assert!(!is_sub("-sub"));
    }

    #[test]
    fn test_split_reads_names_and_sub_scopes() {
        assert_eq!(split("name"), Some(("name", None)));
        assert_eq!(split("name:sub"), Some(("name", Some("sub"))));
        let sub = format!("name:{}", "b".repeat(32));
        assert!(split(&sub).is_some());
        let over = format!("name:{}", "b".repeat(33));
        for bad in [
            ":x",
            "name:",
            "name:a:b",
            "name:a.b",
            "Name:x",
            over.as_str(),
        ] {
            assert_eq!(split(bad), None, "{bad}");
        }
        assert_eq!(parent("name:sub"), Some("name"));
        assert_eq!(parent("name"), None);
    }

    #[test]
    fn test_check_scopes_takes_valid_lists() {
        check_scopes(&owned(&["scope-a", "scope-b", "name:sub"])).unwrap();
        check_scopes(&[]).unwrap();
        let many: Vec<String> = (0..32).map(|i| format!("s{i}")).collect();
        check_scopes(&many).unwrap();
        check_scopes(&owned(&["name:a", "name:b"])).unwrap();
    }

    #[test]
    fn test_check_scopes_refuses_each_rule() {
        let mut many: Vec<String> = (0..32).map(|i| format!("s{i}")).collect();
        many.push("one-more".into());
        for (scopes, rule) in [
            (many, "more than 32"),
            (owned(&["Scope"]), "isn't a name"),
            (owned(&["scope-a", "scope-a"]), "twice"),
            (owned(&["name", "name:sub"]), "beside one of its sub-scopes"),
            (
                owned(&["name:sub", "other", "name"]),
                "beside one of its sub-scopes",
            ),
        ] {
            let error = check_scopes(&scopes).unwrap_err().to_string();
            assert!(error.contains(rule), "{scopes:?}: {error}");
            assert!(!error.contains("Scope\""), "never quotes a scope");
        }
    }

    #[test]
    fn test_holds_covers_sub_scopes_of_a_held_name() {
        let held = owned(&["name", "other:x"]);
        assert!(holds(&held, "name"));
        assert!(holds(&held, "name:any"));
        assert!(holds(&held, "other:x"));
        assert!(
            !holds(&held, "other"),
            "a sub-scope covers nothing but itself"
        );
        assert!(!holds(&held, "other:y"));
        assert!(!holds(&held, "name:a:b"), "not a scope");
    }

    #[test]
    fn test_check_permissions_takes_every_ordered_subset() {
        for mask in 0..32u32 {
            let names: Vec<String> = Permission::ALL
                .iter()
                .enumerate()
                .filter(|(i, _)| mask & (1 << i) != 0)
                .map(|(_, p)| p.as_str().to_owned())
                .collect();
            let parsed = check_permissions(&names).unwrap();
            assert_eq!(permission_names(&parsed), names);
        }
    }

    #[test]
    fn test_check_permissions_refuses_malformed_lists() {
        for (names, rule) in [
            (owned(&["claims.read", "claims.read"]), "twice"),
            (
                owned(&["claims.read", "claims.write", "claims.read"]),
                "twice",
            ),
            (owned(&["reply.add", "claims.read"]), "fixed order"),
            (owned(&["claims.admin", "claims.admin"]), "twice"),
            (
                owned(&["claims.admin", "claims.read", "claims.admin"]),
                "twice",
            ),
            (
                owned(&["reply.add", "claims.admin", "claims.read"]),
                "fixed order",
            ),
        ] {
            for check in [check_permissions, check_issued_permissions] {
                let error = check(&names).unwrap_err().to_string();
                assert!(!error.contains("claims."), "never quotes a name: {error}");
            }
            let error = check_permissions(&names).unwrap_err().to_string();
            assert!(error.contains(rule), "{names:?}: {error}");
        }
    }

    #[test]
    fn test_check_permissions_ignores_unknown_names() {
        use Permission::{ClaimsRead, ReplyAdd};
        for (names, held) in [
            (owned(&["claims.admin"]), vec![]),
            (owned(&["Claims.read"]), vec![]),
            (owned(&[""]), vec![]),
            (
                owned(&["zz", "claims.read", "claims.admin", "reply.add", "aa"]),
                vec![ClaimsRead, ReplyAdd],
            ),
        ] {
            assert_eq!(check_permissions(&names).unwrap(), held, "{names:?}");
            let error = check_issued_permissions(&names).unwrap_err().to_string();
            assert!(error.contains("isn't a Dispatch permission"), "{error}");
        }
        let known = owned(&["claims.read", "reply.add"]);
        assert_eq!(
            check_issued_permissions(&known).unwrap(),
            [ClaimsRead, ReplyAdd]
        );
    }
}
