CREATE TABLE "org_members" (
	"org_id" uuid NOT NULL,
	"user_id" uuid NOT NULL,
	"role" text NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "org_members_org_id_user_id_pk" PRIMARY KEY("org_id","user_id")
);
--> statement-breakpoint
CREATE TABLE "organizations" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"name" text NOT NULL,
	"created_by" uuid,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
ALTER TABLE "audit_log" ADD COLUMN "org_id" uuid;--> statement-breakpoint
ALTER TABLE "invites" ADD COLUMN "org_id" uuid;--> statement-breakpoint
ALTER TABLE "invites" ADD COLUMN "org_role" text;--> statement-breakpoint
ALTER TABLE "projects" ADD COLUMN "org_id" uuid;--> statement-breakpoint
ALTER TABLE "org_members" ADD CONSTRAINT "org_members_org_id_organizations_id_fk" FOREIGN KEY ("org_id") REFERENCES "public"."organizations"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "org_members" ADD CONSTRAINT "org_members_user_id_users_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "organizations" ADD CONSTRAINT "organizations_created_by_users_id_fk" FOREIGN KEY ("created_by") REFERENCES "public"."users"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "org_members_user_idx" ON "org_members" USING btree ("user_id");--> statement-breakpoint
ALTER TABLE "audit_log" ADD CONSTRAINT "audit_log_org_id_organizations_id_fk" FOREIGN KEY ("org_id") REFERENCES "public"."organizations"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "invites" ADD CONSTRAINT "invites_org_id_organizations_id_fk" FOREIGN KEY ("org_id") REFERENCES "public"."organizations"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "projects" ADD CONSTRAINT "projects_org_id_organizations_id_fk" FOREIGN KEY ("org_id") REFERENCES "public"."organizations"("id") ON DELETE restrict ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "audit_org_idx" ON "audit_log" USING btree ("org_id","created_at");--> statement-breakpoint
CREATE INDEX "invites_org_idx" ON "invites" USING btree ("org_id");--> statement-breakpoint
CREATE INDEX "projects_org_idx" ON "projects" USING btree ("org_id");--> statement-breakpoint
-- Data migration: project "admin" is folded into "owner".
UPDATE "project_members" SET "role" = 'owner' WHERE "role" = 'admin';--> statement-breakpoint
UPDATE "invites" SET "role" = 'owner' WHERE "role" = 'admin';--> statement-breakpoint
-- One personal organization per user who owns at least one project.
INSERT INTO "organizations" ("name", "created_by")
SELECT split_part(u."email", '@', 1), u."id"
FROM "users" u
WHERE EXISTS (
  SELECT 1 FROM "project_members" pm WHERE pm."user_id" = u."id" AND pm."role" = 'owner'
);--> statement-breakpoint
INSERT INTO "org_members" ("org_id", "user_id", "role")
SELECT o."id", o."created_by", 'owner' FROM "organizations" o WHERE o."created_by" IS NOT NULL;--> statement-breakpoint
-- Each project moves into the org of its longest-standing owner.
UPDATE "projects" p SET "org_id" = o."id"
FROM "organizations" o
WHERE o."created_by" = (
  SELECT pm."user_id" FROM "project_members" pm
  WHERE pm."project_id" = p."id" AND pm."role" = 'owner'
  ORDER BY pm."created_at", pm."user_id"
  LIMIT 1
);--> statement-breakpoint
-- Projects whose owners no longer exist go to an "Imported" org run by the instance admins.
INSERT INTO "organizations" ("name")
SELECT 'Imported' WHERE EXISTS (SELECT 1 FROM "projects" WHERE "org_id" IS NULL);--> statement-breakpoint
UPDATE "projects" SET "org_id" = (
  SELECT "id" FROM "organizations" WHERE "name" = 'Imported' AND "created_by" IS NULL LIMIT 1
) WHERE "org_id" IS NULL;--> statement-breakpoint
INSERT INTO "org_members" ("org_id", "user_id", "role")
SELECT o."id", u."id", 'owner'
FROM "organizations" o CROSS JOIN "users" u
WHERE o."name" = 'Imported' AND o."created_by" IS NULL AND u."is_admin"
ON CONFLICT DO NOTHING;--> statement-breakpoint
-- Everyone else in a project becomes a member of its org.
INSERT INTO "org_members" ("org_id", "user_id", "role")
SELECT DISTINCT p."org_id", pm."user_id", 'member'
FROM "project_members" pm JOIN "projects" p ON p."id" = pm."project_id"
ON CONFLICT DO NOTHING;--> statement-breakpoint
UPDATE "invites" i SET "org_id" = p."org_id", "org_role" = 'member'
FROM "projects" p WHERE p."id" = i."project_id";--> statement-breakpoint
ALTER TABLE "projects" ALTER COLUMN "org_id" SET NOT NULL;