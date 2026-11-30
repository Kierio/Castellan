PRAGMA foreign_keys=OFF;--> statement-breakpoint
CREATE TABLE `__new_remediation` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`ref` text NOT NULL,
	`title` text NOT NULL,
	`owner` text NOT NULL,
	`status` text DEFAULT 'open' NOT NULL,
	`dueAt` integer,
	`notes` text,
	`fixKey` text,
	`auto` integer DEFAULT false NOT NULL,
	`jiraKey` text,
	`jiraUrl` text,
	`jiraStatus` text,
	`jiraStatusCategory` text,
	`jiraSyncedAt` integer,
	`jiraDoneAt` integer,
	`verifiedAt` integer,
	`remindedSoonAt` integer,
	`remindedBreachAt` integer,
	`createdAt` integer NOT NULL,
	`createdBy` text NOT NULL
);
--> statement-breakpoint
INSERT INTO `__new_remediation`("id", "ref", "title", "owner", "status", "dueAt", "notes", "fixKey", "auto", "jiraKey", "jiraUrl", "jiraStatus", "jiraStatusCategory", "jiraSyncedAt", "jiraDoneAt", "verifiedAt", "remindedSoonAt", "remindedBreachAt", "createdAt", "createdBy") SELECT "id", "ref", "title", "owner", "status", "dueAt", "notes", "fixKey", "auto", "jiraKey", "jiraUrl", "jiraStatus", "jiraStatusCategory", "jiraSyncedAt", "jiraDoneAt", "verifiedAt", "remindedSoonAt", "remindedBreachAt", "createdAt", "createdBy" FROM `remediation`;--> statement-breakpoint
DROP TABLE `remediation`;--> statement-breakpoint
ALTER TABLE `__new_remediation` RENAME TO `remediation`;--> statement-breakpoint
PRAGMA foreign_keys=ON;--> statement-breakpoint
ALTER TABLE `vulnerability` DROP COLUMN `pluginId`;--> statement-breakpoint
ALTER TABLE `vulnerability` DROP COLUMN `vpr`;