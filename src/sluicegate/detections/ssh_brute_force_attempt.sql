WITH failed_attempts AS (
    SELECT
        "event.id",
        "@timestamp",
        "log.file.path",
        "sluicegate.log.line_number",
        "source.ip",
        "host.name",
        "user.name",
        unixepoch("@timestamp") AS t,
        COALESCE("sluicegate.ssh.repeat_count", 1) AS attempts
    FROM events
    WHERE "event.outcome" = 'failure'
      AND "system.auth.ssh.method" IN ('password', 'keyboard-interactive')
      AND "event.action" = 'ssh_login'
      AND "source.ip" IS NOT NULL
),
marked AS (
    SELECT
        *,
        SUM(attempts) OVER (
            PARTITION BY "source.ip"
            ORDER BY t
            RANGE BETWEEN 60 PRECEDING AND CURRENT ROW
        ) AS in_60s,
        CASE
            WHEN t - LAG(t) OVER (
                PARTITION BY "source.ip"
                ORDER BY t, "log.file.path", "sluicegate.log.line_number"
            ) <= 300 THEN 0
            ELSE 1
        END AS starts_episode
    FROM failed_attempts
),
numbered AS (
    SELECT
        *,
        SUM(starts_episode) OVER (
            PARTITION BY "source.ip"
            ORDER BY t, "log.file.path", "sluicegate.log.line_number"
            ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW
        ) AS episode
    FROM marked
)
SELECT
    "source.ip",
    episode,
    MIN("@timestamp") AS "event.start",
    MAX("@timestamp") AS "event.end",
    SUM(attempts) AS "sluicegate.failure_count",
    COUNT(*) AS "sluicegate.evidence_event_count",
    MAX(in_60s) AS peak_in_60s,
    COUNT(DISTINCT "user.name") AS "sluicegate.users_tried_count"
FROM numbered
GROUP BY "source.ip", episode
HAVING MAX(in_60s) >= 5
ORDER BY "event.start", "source.ip";