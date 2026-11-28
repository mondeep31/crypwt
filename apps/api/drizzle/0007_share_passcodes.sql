CREATE TABLE "secret_share_items" (
	"share_id" uuid NOT NULL,
	"secret_id" uuid NOT NULL,
	CONSTRAINT "secret_share_items_share_id_secret_id_pk" PRIMARY KEY("share_id","secret_id")
);
--> statement-breakpoint
ALTER TABLE "secret_shares" ALTER COLUMN "secret_id" DROP NOT NULL;--> statement-breakpoint
ALTER TABLE "secret_shares" ADD COLUMN "version" integer DEFAULT 1 NOT NULL;--> statement-breakpoint
ALTER TABLE "secret_shares" ADD COLUMN "verifier_hash" text;--> statement-breakpoint
ALTER TABLE "secret_shares" ADD COLUMN "failed_attempts" integer DEFAULT 0 NOT NULL;--> statement-breakpoint
ALTER TABLE "secret_share_items" ADD CONSTRAINT "secret_share_items_share_id_secret_shares_id_fk" FOREIGN KEY ("share_id") REFERENCES "public"."secret_shares"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "secret_share_items" ADD CONSTRAINT "secret_share_items_secret_id_secrets_id_fk" FOREIGN KEY ("secret_id") REFERENCES "public"."secrets"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "secret_share_items_secret_idx" ON "secret_share_items" USING btree ("secret_id");