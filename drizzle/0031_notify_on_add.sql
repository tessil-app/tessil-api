ALTER TABLE "transfers" ADD COLUMN "notify_on_add" boolean DEFAULT false NOT NULL;--> statement-breakpoint
ALTER TABLE "transfers" ADD COLUMN "add_notified_at" timestamp with time zone;