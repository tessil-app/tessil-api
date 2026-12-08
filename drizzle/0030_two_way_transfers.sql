ALTER TABLE "transfers" ADD COLUMN "add_token_hash" varchar(64);--> statement-breakpoint
ALTER TABLE "transfers" ADD COLUMN "parent_id" varchar(21);--> statement-breakpoint
CREATE INDEX "transfers_parent_id_idx" ON "transfers" USING btree ("parent_id") WHERE "transfers"."parent_id" IS NOT NULL;