CREATE TABLE IF NOT EXISTS "victims" (
    "id" TEXT NOT NULL,
    "hostname" TEXT NOT NULL,
    "key" TEXT,
    "code" TEXT,
    "upload_time" BIGINT,
    "complete" BOOLEAN NOT NULL,
    PRIMARY KEY ("id")
);