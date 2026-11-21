ALTER TABLE "audit_log" ADD COLUMN "actor_email" text;--> statement-breakpoint
ALTER TABLE "users" ADD COLUMN "disabled_at" timestamp with time zone;--> statement-breakpoint
UPDATE "audit_log" SET "actor_email" = "users"."email" FROM "users" WHERE "audit_log"."actor_id" = "users"."id";
