CREATE TABLE `alert_rule` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`name` text NOT NULL,
	`source` text,
	`titleContains` text NOT NULL,
	`entityContains` text,
	`maxSeverity` integer DEFAULT 2 NOT NULL,
	`reason` text NOT NULL,
	`expiresAt` integer NOT NULL,
	`createdAt` integer NOT NULL,
	`createdBy` text NOT NULL,
	`revokedAt` integer,
	`matchCount` integer DEFAULT 0 NOT NULL,
	`lastMatchedAt` integer
);
--> statement-breakpoint
CREATE TABLE `control_evidence` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`controlId` integer NOT NULL,
	`at` integer NOT NULL,
	`kind` text NOT NULL,
	`summary` text NOT NULL,
	`ref` text,
	`createdBy` text NOT NULL,
	FOREIGN KEY (`controlId`) REFERENCES `control`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `control_evidence_control_idx` ON `control_evidence` (`controlId`,`at`);--> statement-breakpoint
CREATE TABLE `expiry_watch` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`kind` text NOT NULL,
	`name` text NOT NULL,
	`host` text,
	`port` integer,
	`autoCheck` integer DEFAULT false NOT NULL,
	`expiresAt` integer,
	`owner` text,
	`notes` text,
	`issuer` text,
	`subject` text,
	`lastCheckedAt` integer,
	`lastError` text,
	`notifiedStage` integer DEFAULT 0 NOT NULL,
	`createdAt` integer NOT NULL,
	`createdBy` text NOT NULL
);
--> statement-breakpoint
CREATE TABLE `owner_rule` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`sort` integer NOT NULL,
	`field` text NOT NULL,
	`pattern` text NOT NULL,
	`owner` text NOT NULL,
	`jiraAccountId` text,
	`createdAt` integer NOT NULL,
	`createdBy` text NOT NULL
);
--> statement-breakpoint
CREATE TABLE `policy_doc` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`title` text NOT NULL,
	`owner` text NOT NULL,
	`version` text,
	`status` text DEFAULT 'draft' NOT NULL,
	`approvedAt` integer,
	`nextReviewAt` integer,
	`link` text,
	`notes` text,
	`createdAt` integer NOT NULL,
	`updatedAt` integer NOT NULL
);
--> statement-breakpoint
CREATE TABLE `remediation_vuln` (
	`remediationId` integer NOT NULL,
	`vulnerabilityId` integer NOT NULL,
	`addedAt` integer NOT NULL,
	PRIMARY KEY(`remediationId`, `vulnerabilityId`),
	FOREIGN KEY (`remediationId`) REFERENCES `remediation`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`vulnerabilityId`) REFERENCES `vulnerability`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `remediation_vuln_vuln_idx` ON `remediation_vuln` (`vulnerabilityId`);--> statement-breakpoint
CREATE TABLE `report_snapshot` (
	`month` text PRIMARY KEY NOT NULL,
	`generatedAt` integer NOT NULL,
	`data` text NOT NULL
);
--> statement-breakpoint
CREATE TABLE `supplier` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`name` text NOT NULL,
	`service` text NOT NULL,
	`criticality` text DEFAULT 'medium' NOT NULL,
	`dataShared` text,
	`owner` text NOT NULL,
	`contact` text,
	`assurance` text,
	`contractEnd` integer,
	`lastReviewedAt` integer,
	`nextReviewAt` integer,
	`status` text DEFAULT 'active' NOT NULL,
	`notes` text,
	`createdAt` integer NOT NULL,
	`updatedAt` integer NOT NULL
);
--> statement-breakpoint
DROP INDEX `vuln_plugin_idx`;--> statement-breakpoint
ALTER TABLE `vulnerability` ADD `source` text DEFAULT 'tenable' NOT NULL;--> statement-breakpoint
ALTER TABLE `vulnerability` ADD `externalId` text DEFAULT '' NOT NULL;--> statement-breakpoint
ALTER TABLE `vulnerability` ADD `vendorScore` real;--> statement-breakpoint
ALTER TABLE `vulnerability` ADD `product` text;--> statement-breakpoint
ALTER TABLE `vulnerability` ADD `breachNotifiedAt` integer;--> statement-breakpoint
-- Carry the Tenable identifiers into the scanner-neutral columns before the unique index is built.
UPDATE `vulnerability` SET `externalId` = `pluginId`, `vendorScore` = `vpr`;--> statement-breakpoint
CREATE UNIQUE INDEX `vuln_source_idx` ON `vulnerability` (`source`,`externalId`);--> statement-breakpoint
CREATE INDEX `vuln_product_idx` ON `vulnerability` (`product`);--> statement-breakpoint
ALTER TABLE `alert` ADD `entityKey` text;--> statement-breakpoint
ALTER TABLE `alert` ADD `ruleId` integer;--> statement-breakpoint
CREATE INDEX `alert_entity_idx` ON `alert` (`entityKey`);--> statement-breakpoint
ALTER TABLE `asset` ADD `qualysId` text;--> statement-breakpoint
ALTER TABLE `asset` ADD `qualysSeenAt` integer;--> statement-breakpoint
ALTER TABLE `connector_state` ADD `failNotifiedAt` integer;--> statement-breakpoint
ALTER TABLE `control` ADD `theme` text;--> statement-breakpoint
ALTER TABLE `control` ADD `measure` text;--> statement-breakpoint
ALTER TABLE `control` ADD `taskTemplateId` integer;--> statement-breakpoint
CREATE INDEX `control_theme_idx` ON `control` (`theme`);--> statement-breakpoint
ALTER TABLE `remediation` ADD `fixKey` text;--> statement-breakpoint
ALTER TABLE `remediation` ADD `auto` integer DEFAULT false NOT NULL;--> statement-breakpoint
ALTER TABLE `remediation` ADD `jiraDoneAt` integer;--> statement-breakpoint
ALTER TABLE `remediation` ADD `verifiedAt` integer;--> statement-breakpoint
ALTER TABLE `remediation` ADD `remindedSoonAt` integer;--> statement-breakpoint
ALTER TABLE `remediation` ADD `remindedBreachAt` integer;--> statement-breakpoint
-- Existing remediation items keep the vulnerability they were raised for.
INSERT INTO `remediation_vuln` (`remediationId`, `vulnerabilityId`, `addedAt`) SELECT `id`, `vulnerabilityId`, `createdAt` FROM `remediation`;--> statement-breakpoint
-- Grouping key for existing alerts: lower-case UPN, IP address as is, otherwise the short hostname.
UPDATE `alert` SET `entityKey` = lower(CASE WHEN instr(`entity`, '@') > 0 THEN `entity` WHEN `entity` GLOB '[0-9]*.[0-9]*.[0-9]*.[0-9]*' THEN `entity` WHEN instr(`entity`, '.') > 0 THEN substr(`entity`, 1, instr(`entity`, '.') - 1) ELSE `entity` END) WHERE `entity` IS NOT NULL;
