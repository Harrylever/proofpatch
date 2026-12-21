-- PR Guard state (docs/superpowers/specs/2026-12-21-pr-guard-design.md).

CREATE TABLE installations (
    installation_id bigint PRIMARY KEY,
    account_login   text NOT NULL,
    account_type    text NOT NULL DEFAULT '',
    created_at      timestamptz NOT NULL DEFAULT now(),
    removed_at      timestamptz
);

-- One row per repository the App is installed on (lower-case owner/name).
CREATE TABLE repos (
    repo            text PRIMARY KEY,
    installation_id bigint NOT NULL REFERENCES installations(installation_id),
    added_at        timestamptz NOT NULL DEFAULT now(),
    removed_at      timestamptz
);

-- Every exploit proven by a marker on a repo with the App installed. The plan is the saved
-- requests + marker; variants are the payload variants that worked on the original app.
CREATE TABLE guarded_exploits (
    id            bigserial PRIMARY KEY,
    repo          text NOT NULL REFERENCES repos(repo),
    app_folder    text NOT NULL DEFAULT '',
    source_run_id text NOT NULL,
    finding_id    text NOT NULL,
    route         text NOT NULL,
    method        text NOT NULL,
    vuln_type     text NOT NULL DEFAULT '',
    sink_kind     text NOT NULL DEFAULT '',
    plan          jsonb NOT NULL,
    variants      jsonb NOT NULL DEFAULT '[]',
    -- hash of the plan (steps, marker, variants): cached base results from another plan hash
    -- are deleted when the exploit is updated and are never reused
    generation    text NOT NULL DEFAULT '',
    active        boolean NOT NULL DEFAULT true,
    guarded_at    timestamptz NOT NULL DEFAULT now(),
    UNIQUE (repo, app_folder, finding_id)
);

-- One check per (repo, head commit, base commit).
CREATE TABLE checks (
    id           bigserial PRIMARY KEY,
    repo         text NOT NULL,
    pr_number    integer NOT NULL,
    head_sha     text NOT NULL,
    base_sha     text NOT NULL,
    base_ref     text NOT NULL DEFAULT '',
    head_ref     text NOT NULL DEFAULT '',
    head_repo    text NOT NULL DEFAULT '',        -- full name of the repo the head commit lives in (forks)
    check_run_id bigint,
    comment_id   bigint,
    status       text NOT NULL DEFAULT 'preparing', -- preparing | queued | running | done | cancelled
    conclusion   text,                             -- success | neutral | failure
    title        text,
    summary      text,
    results      jsonb,
    error        text,
    published    boolean NOT NULL DEFAULT false,   -- the conclusion reached GitHub's check run
    queued_at    timestamptz NOT NULL DEFAULT now(),
    started_at   timestamptz,
    finished_at  timestamptz,
    UNIQUE (repo, head_sha, base_sha)
);

-- Base-side results are reused by every PR that targets the same base commit.
CREATE TABLE base_results (
    repo       text NOT NULL,
    base_sha   text NOT NULL,
    exploit_id bigint NOT NULL REFERENCES guarded_exploits(id) ON DELETE CASCADE,
    result     jsonb NOT NULL,
    generation text NOT NULL DEFAULT '',
    checked_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (repo, base_sha, exploit_id)
);

-- Open pull requests per repo, from pull_request events: a push to a base branch re-checks the
-- open PRs targeting it.
CREATE TABLE pull_requests (
    repo     text NOT NULL,
    number   integer NOT NULL,
    head_sha text NOT NULL,
    head_ref text NOT NULL DEFAULT '',
    base_ref  text NOT NULL DEFAULT '',
    head_repo text NOT NULL DEFAULT '',   -- full name of the repo the head commit lives in (forks)
    is_open   boolean NOT NULL DEFAULT true,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (repo, number)
);

-- Every admitted check execution, reruns included, for the hourly and daily limits.
CREATE TABLE executions (
    id              bigserial PRIMARY KEY,
    repo            text NOT NULL,
    installation_id bigint NOT NULL,
    at              timestamptz NOT NULL DEFAULT now()
);
