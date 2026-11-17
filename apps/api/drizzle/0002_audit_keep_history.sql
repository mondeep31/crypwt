ALTER TABLE "audit_log" DROP CONSTRAINT "audit_log_project_id_projects_id_fk";
--> statement-breakpoint
ALTER TABLE "audit_log" ADD COLUMN "project_name" text;--> statement-breakpoint
ALTER TABLE "audit_log" ADD CONSTRAINT "audit_log_project_id_projects_id_fk" FOREIGN KEY ("project_id") REFERENCES "public"."projects"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
UPDATE "audit_log" SET "project_name" = "projects"."name" FROM "projects" WHERE "audit_log"."project_id" = "projects"."id";
