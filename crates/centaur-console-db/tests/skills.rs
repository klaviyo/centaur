//! DB-backed tests for the skills listed in agents' system prompts.
//!
//! Set `CONSOLE_DB_TEST_DATABASE_URL` to a database migrated with
//! `cargo run -p centaur-console-db --example migrate -- <url>`. Each test inserts uniquely named rows, so tests can
//! share one database and run in parallel.

use centaur_console_db::areas::automation::{
    SKILL_MAX_DESCRIPTION_CHARS, Skill, SkillDraft, SkillWriteError, SkillsTab, add_skill_editor,
    add_skill_reader, archive_skill, catalog_skill, catalog_skill_by_name, create_skill,
    editable_skill, list_skills, owned_skill, prompt_skills, remove_skill_reader, skill_by_id,
    skill_readers, update_skill,
};
use sqlx::PgPool;

mod common;

use common::database;

async fn user(pool: &PgPool, email: &str, status: &str) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO users (email, status, created_at, updated_at) \
         VALUES ($1, $2, now(), now()) RETURNING id",
    )
    .bind(email)
    .bind(status)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn principal(pool: &PgPool, foreign_id: &str, console_user_id: Option<i64>, by: i64) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO principals (foreign_id, name, kind, console_user_id, labels, created_by_id, \
             created_at, updated_at) \
         VALUES ($1, 'Principal', 'console_user', $2, '{}', $3, now(), now()) RETURNING id",
    )
    .bind(foreign_id)
    .bind(console_user_id)
    .bind(by)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn skill(pool: &PgPool, owner: i64, name: &str, visibility: &str, listed: bool) -> Skill {
    let draft = SkillDraft {
        name: Some(name.to_owned()),
        description: Some(format!("Use {name}.")),
        content: Some("# Instructions".to_owned()),
        visibility: Some(visibility.to_owned()),
        listed_in_prompt: Some(listed),
        ..SkillDraft::default()
    };
    create_skill(pool, owner, draft, &[])
        .await
        .unwrap_or_else(|error| panic!("create {name}: {error:?}"))
}

#[tokio::test]
async fn prompts_list_the_listed_skills_the_principal_may_read() {
    let Some(pool) = database().await else {
        return;
    };
    let unique = format!("{:016x}", rand::random::<u64>());
    let name = |label: &str| format!("{label}-{unique}");
    let owner = user(&pool, &format!("owner-{unique}@example.com"), "active").await;
    let other = user(&pool, &format!("other-{unique}@example.com"), "active").await;
    let disabled = user(&pool, &format!("disabled-{unique}@example.com"), "disabled").await;
    let linked = principal(&pool, &name("linked"), Some(owner), owner).await;
    let unlinked = principal(&pool, &name("unlinked"), None, owner).await;
    let inactive = principal(&pool, &name("inactive"), Some(disabled), owner).await;

    let default = create_skill(
        &pool,
        owner,
        SkillDraft {
            name: Some(name("default")),
            description: Some("Use it.".to_owned()),
            content: Some("# Instructions".to_owned()),
            ..SkillDraft::default()
        },
        &[],
    )
    .await
    .unwrap();
    assert!(!default.listed_in_prompt, "a new skill is unlisted");
    skill(&pool, owner, &name("shared"), "shared", true).await;
    skill(&pool, owner, &name("mine"), "private", true).await;
    let edited = skill(&pool, other, &name("edited"), "private", true).await;
    add_skill_editor(&pool, edited.id, owner).await.unwrap();
    skill(&pool, other, &name("theirs"), "private", true).await;
    let archived = skill(&pool, owner, &name("archived"), "shared", true).await;
    archive_skill(&pool, archived.id).await.unwrap();

    let listed = async |principal: i64| {
        prompt_skills(&pool, principal)
            .await
            .unwrap()
            .into_iter()
            .filter(|skill| skill.name.ends_with(&unique))
            .map(|skill| skill.name)
            .collect::<Vec<_>>()
    };
    assert_eq!(
        listed(linked).await,
        [name("edited"), name("mine"), name("shared")]
    );
    // Without an active linked user, only shared skills.
    assert_eq!(listed(unlinked).await, [name("shared")]);
    assert_eq!(listed(inactive).await, [name("shared")]);
    // A principal that does not exist lists nothing.
    assert_eq!(listed(-1).await, Vec::<String>::new());

    // Listing is an ordinary skill edit; leaving it out keeps it.
    let relisted = update_skill(
        &pool,
        &default,
        SkillDraft {
            listed_in_prompt: Some(true),
            ..SkillDraft::default()
        },
        None,
    )
    .await
    .unwrap();
    assert!(relisted.listed_in_prompt);
    let kept = update_skill(
        &pool,
        &relisted,
        SkillDraft {
            description: Some("Use it differently.".to_owned()),
            ..SkillDraft::default()
        },
        None,
    )
    .await
    .unwrap();
    assert!(kept.listed_in_prompt);
    assert_eq!(listed(unlinked).await, [name("default"), name("shared")]);
}

#[tokio::test]
async fn skill_descriptions_are_bounded() {
    let Some(pool) = database().await else {
        return;
    };
    let unique = format!("{:016x}", rand::random::<u64>());
    let owner = user(&pool, &format!("long-{unique}@example.com"), "active").await;
    let draft = |chars: usize| SkillDraft {
        name: Some(format!("long-{chars}-{unique}")),
        description: Some("x".repeat(chars)),
        content: Some("# Instructions".to_owned()),
        ..SkillDraft::default()
    };
    create_skill(&pool, owner, draft(SKILL_MAX_DESCRIPTION_CHARS), &[])
        .await
        .unwrap();
    let error = create_skill(&pool, owner, draft(SKILL_MAX_DESCRIPTION_CHARS + 1), &[])
        .await
        .unwrap_err();
    assert!(matches!(error, SkillWriteError::Invalid(_)), "{error:?}");
}

fn ids(skills: &[Skill]) -> Vec<i64> {
    skills.iter().map(|skill| skill.id).collect()
}

/// Whether the skill is visible in every place a viewer may read it: the
/// catalog listing (the sandbox list and search), the OID and name lookups
/// (the console detail and the sandbox read), and the "mine" tab.
async fn visibility(pool: &PgPool, viewer: Option<i64>, skill: &Skill) -> (bool, bool, bool, bool) {
    let listed = list_skills(pool, viewer, SkillsTab::Catalog, None)
        .await
        .unwrap();
    let mine = list_skills(pool, viewer, SkillsTab::Mine, None)
        .await
        .unwrap();
    (
        ids(&listed).contains(&skill.id),
        ids(&mine).contains(&skill.id),
        catalog_skill(pool, viewer, &skill.oid())
            .await
            .unwrap()
            .is_some(),
        catalog_skill_by_name(pool, viewer, &skill.name)
            .await
            .unwrap()
            .is_some(),
    )
}

#[tokio::test]
async fn readers_see_private_skills_but_cannot_edit_them() {
    let Some(pool) = database().await else {
        return;
    };
    let unique = format!("{:016x}", rand::random::<u64>());
    let name = |label: &str| format!("{label}-{unique}");
    let owner = user(&pool, &format!("owner-{unique}@example.com"), "active").await;
    let reader = user(&pool, &format!("reader-{unique}@example.com"), "active").await;
    let stranger = user(&pool, &format!("stranger-{unique}@example.com"), "active").await;
    let private = skill(&pool, owner, &name("private"), "private", true).await;
    let (reader_principal, stranger_principal) = (
        principal(&pool, &name("reader"), Some(reader), owner).await,
        principal(&pool, &name("stranger"), Some(stranger), owner).await,
    );
    let prompt_names = async |principal: i64| {
        prompt_skills(&pool, principal)
            .await
            .unwrap()
            .into_iter()
            .map(|skill| skill.name)
            .filter(|skill| skill.ends_with(&unique))
            .collect::<Vec<_>>()
    };

    // Before a grant, only the owner sees it.
    for viewer in [Some(reader), Some(stranger), None] {
        assert_eq!(
            visibility(&pool, viewer, &private).await,
            (false, false, false, false),
            "{viewer:?}"
        );
    }
    assert_eq!(prompt_names(reader_principal).await, Vec::<String>::new());

    add_skill_reader(&pool, private.id, reader).await.unwrap();
    // The reader sees it everywhere an editor would, including the sandbox
    // prompt listing; nobody else gains anything.
    assert_eq!(
        visibility(&pool, Some(reader), &private).await,
        (true, true, true, true)
    );
    assert_eq!(prompt_names(reader_principal).await, [name("private")]);
    assert_eq!(
        visibility(&pool, Some(stranger), &private).await,
        (false, false, false, false)
    );
    assert!(!visibility(&pool, None, &private).await.0);
    assert_eq!(prompt_names(stranger_principal).await, Vec::<String>::new());
    // Searching reaches it too.
    let found = list_skills(&pool, Some(reader), SkillsTab::Catalog, Some(&private.name))
        .await
        .unwrap();
    assert_eq!(ids(&found), [private.id]);
    // But never as an editor, owner, or through the directory.
    let reference = private.oid();
    assert!(
        editable_skill(&pool, reader, &reference)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        owned_skill(&pool, reader, &reference)
            .await
            .unwrap()
            .is_none()
    );
    let directory = list_skills(&pool, Some(reader), SkillsTab::Directory, None)
        .await
        .unwrap();
    assert!(!ids(&directory).contains(&private.id));

    // A disabled reader sees nothing, and the grant returns with the account.
    sqlx::query("UPDATE users SET status = 'disabled' WHERE id = $1")
        .bind(reader)
        .execute(&pool)
        .await
        .unwrap();
    assert!(!visibility(&pool, Some(reader), &private).await.0);
    assert_eq!(prompt_names(reader_principal).await, Vec::<String>::new());
    assert_eq!(skill_readers(&pool, private.id).await.unwrap().len(), 1);
    sqlx::query("UPDATE users SET status = 'active' WHERE id = $1")
        .bind(reader)
        .execute(&pool)
        .await
        .unwrap();
    assert!(visibility(&pool, Some(reader), &private).await.0);

    // An archived skill leaves the reader's catalog.
    let archived = skill(&pool, owner, &name("archived"), "private", false).await;
    add_skill_reader(&pool, archived.id, reader).await.unwrap();
    archive_skill(&pool, archived.id).await.unwrap();
    assert_eq!(
        visibility(&pool, Some(reader), &archived).await,
        (false, false, false, false)
    );

    // Revoking removes access at once.
    assert!(
        remove_skill_reader(&pool, private.id, reader)
            .await
            .unwrap()
    );
    assert_eq!(
        visibility(&pool, Some(reader), &private).await,
        (false, false, false, false)
    );
    assert_eq!(prompt_names(reader_principal).await, Vec::<String>::new());
}

#[tokio::test]
async fn reader_grants_are_idempotent_owner_excluded_and_bump_the_skill() {
    let Some(pool) = database().await else {
        return;
    };
    let unique = format!("{:016x}", rand::random::<u64>());
    let owner = user(&pool, &format!("owner-{unique}@example.com"), "active").await;
    let reader = user(&pool, &format!("reader-{unique}@example.com"), "active").await;
    let private = skill(&pool, owner, &format!("grants-{unique}"), "private", false).await;

    add_skill_reader(&pool, private.id, reader).await.unwrap();
    add_skill_reader(&pool, private.id, reader).await.unwrap();
    let granted = skill_by_id(&pool, private.id).await.unwrap().unwrap();
    // The second grant changed nothing.
    assert_eq!(granted.lock_version, private.lock_version + 1);
    let readers = skill_readers(&pool, private.id).await.unwrap();
    assert_eq!(
        readers.iter().map(|user| user.id).collect::<Vec<_>>(),
        [reader]
    );

    // The owner cannot read their own skill through a grant.
    let error = add_skill_reader(&pool, private.id, owner)
        .await
        .unwrap_err();
    assert!(matches!(error, SkillWriteError::Invalid(_)), "{error:?}");
    assert!(matches!(
        add_skill_reader(&pool, -1, reader).await.unwrap_err(),
        SkillWriteError::Missing
    ));

    // A disabled user's grant can be revoked; revoking twice changes nothing.
    sqlx::query("UPDATE users SET status = 'disabled' WHERE id = $1")
        .bind(reader)
        .execute(&pool)
        .await
        .unwrap();
    assert!(
        remove_skill_reader(&pool, private.id, reader)
            .await
            .unwrap()
    );
    assert!(
        !remove_skill_reader(&pool, private.id, reader)
            .await
            .unwrap()
    );
    let revoked = skill_by_id(&pool, private.id).await.unwrap().unwrap();
    assert_eq!(revoked.lock_version, private.lock_version + 2);
    assert!(skill_readers(&pool, private.id).await.unwrap().is_empty());
}

#[tokio::test]
async fn saves_validate_reader_ids_and_keep_grants_when_omitted() {
    let Some(pool) = database().await else {
        return;
    };
    let unique = format!("{:016x}", rand::random::<u64>());
    let owner = user(&pool, &format!("owner-{unique}@example.com"), "active").await;
    let reader = user(&pool, &format!("reader-{unique}@example.com"), "active").await;
    let other = user(&pool, &format!("other-{unique}@example.com"), "active").await;
    let disabled = user(&pool, &format!("disabled-{unique}@example.com"), "disabled").await;
    let oid = |id: i64| centaur_console_db::oid("usr", id);
    let draft = |readers: Option<Vec<String>>| SkillDraft {
        name: Some(format!("readers-{unique}")),
        description: Some("Use it.".to_owned()),
        content: Some("# Instructions".to_owned()),
        visibility: Some("private".to_owned()),
        reader_oids: readers,
        ..SkillDraft::default()
    };

    // A create takes readers, ordered however the owner sent them.
    let created = create_skill(&pool, owner, draft(Some(vec![oid(reader)])), &[])
        .await
        .unwrap();
    let readers = async |skill: i64| {
        skill_readers(&pool, skill)
            .await
            .unwrap()
            .into_iter()
            .map(|user| user.id)
            .collect::<Vec<_>>()
    };
    assert_eq!(readers(created.id).await, [reader]);

    // A content save without `reader_oids` keeps the grants, even a disabled
    // reader's.
    sqlx::query("UPDATE users SET status = 'disabled' WHERE id = $1")
        .bind(reader)
        .execute(&pool)
        .await
        .unwrap();
    let edit = SkillDraft {
        content: Some("# Edited".to_owned()),
        ..SkillDraft::default()
    };
    let edited = update_skill(&pool, &created, edit, None).await.unwrap();
    assert_eq!(edited.content, "# Edited");
    assert_eq!(readers(created.id).await, [reader]);

    // Every unavailable reference rejects the whole save, naming "readers".
    for bad in [
        oid(disabled),
        oid(owner),
        oid(i64::MAX),
        "not-an-oid".to_owned(),
        // Disabled since the grant, so it is no longer a valid selection.
        oid(reader),
    ] {
        let rejected = SkillDraft {
            content: Some("# Must not save".to_owned()),
            reader_oids: Some(vec![oid(other), bad.clone()]),
            ..SkillDraft::default()
        };
        let error = update_skill(&pool, &edited, rejected, None)
            .await
            .unwrap_err();
        let SkillWriteError::Invalid(errors) = error else {
            panic!("{bad}: {error:?}");
        };
        let readers_errors: Vec<_> = errors
            .entries()
            .filter(|(attribute, _)| *attribute == "readers")
            .collect();
        assert_eq!(
            readers_errors,
            [(
                "readers",
                ["include an unavailable user".to_owned()].as_slice()
            )],
            "{bad}"
        );
        let stored = skill_by_id(&pool, created.id).await.unwrap().unwrap();
        assert_eq!(stored.content, "# Edited", "{bad}");
        assert_eq!(readers(created.id).await, [reader], "{bad}");
    }
    assert!(matches!(
        create_skill(
            &pool,
            owner,
            SkillDraft {
                name: Some(format!("rejected-{unique}")),
                ..draft(Some(vec![oid(disabled)]))
            },
            &[],
        )
        .await
        .unwrap_err(),
        SkillWriteError::Invalid(_)
    ));

    // An explicit selection replaces the grants; an empty one clears them.
    let replaced = update_skill(
        &pool,
        &edited,
        SkillDraft {
            reader_oids: Some(vec![oid(other)]),
            ..SkillDraft::default()
        },
        None,
    )
    .await
    .unwrap();
    assert_eq!(readers(created.id).await, [other]);
    assert!(replaced.lock_version > edited.lock_version);
    update_skill(
        &pool,
        &replaced,
        SkillDraft {
            reader_oids: Some(Vec::new()),
            ..SkillDraft::default()
        },
        None,
    )
    .await
    .unwrap();
    assert!(readers(created.id).await.is_empty());
}
