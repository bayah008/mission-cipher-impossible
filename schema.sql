-- schema.sql : jadual leaderboard Cipher Quest (SQLite)
-- game.py cipher_quest.db akan dicipta automatik; fail ini untuk dokumentasi report.
CREATE TABLE IF NOT EXISTS leaderboard (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    agent        TEXT    NOT NULL,                       -- nama agent
    level        TEXT    NOT NULL,                       -- Easy / Medium / Hard
    score        INTEGER NOT NULL,                       -- markah akhir
    time_seconds REAL    NOT NULL,                       -- jumlah masa semua stage
    played_at    TEXT    NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Top 10: skor tertinggi dulu, kalau sama masa paling laju
SELECT agent, level, score, time_seconds
FROM leaderboard
ORDER BY score DESC, time_seconds ASC
LIMIT 10;
