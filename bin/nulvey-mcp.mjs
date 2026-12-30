#!/usr/bin/env node

// packages/mcp/src/mcp-server.ts
var DEFAULT_NULVEY_API_ORIGIN = "https://nulvey-api.nexatools.in";
var MCP_SERVER_INFO = {
  name: "nulvey-mcp",
  version: "2.1.1"
};
var MCP_SUPPORTED_PROTOCOL_VERSIONS = [
  "2025-06-18",
  "2025-03-26",
  "2024-11-05"
];
var DEFAULT_MCP_PROTOCOL_VERSION = "2025-03-26";
var MAX_MCP_BATCH_SIZE = 20;
var REQUEST_TIMEOUT_MS = 15e3;
function negotiateMcpProtocolVersion(requested) {
  const clean = typeof requested === "string" ? requested.trim() : "";
  if (MCP_SUPPORTED_PROTOCOL_VERSIONS.includes(clean)) {
    return clean;
  }
  return DEFAULT_MCP_PROTOCOL_VERSION;
}
function resolveSafeNulveyApiBaseUrl(rawUrl) {
  const candidate = String(rawUrl || "").trim() || DEFAULT_NULVEY_API_ORIGIN;
  let parsed;
  try {
    parsed = new URL(candidate);
  } catch {
    throw new Error("Invalid NULVEY_API_BASE_URL: must be a valid URL.");
  }
  if (parsed.username || parsed.password) {
    throw new Error("NULVEY_API_BASE_URL must not contain embedded credentials.");
  }
  const host = parsed.hostname.toLowerCase();
  const isLocalDev = host === "localhost" || host === "127.0.0.1" || host === "::1";
  if (parsed.protocol !== "https:" && !(parsed.protocol === "http:" && isLocalDev)) {
    throw new Error("NULVEY_API_BASE_URL must use HTTPS (or localhost HTTP for local development).");
  }
  return parsed.origin;
}
function validateSafeResourceId(rawId, fieldName) {
  const clean = String(rawId || "").trim();
  if (!clean || clean.length > 128 || clean === "." || clean === "..") {
    throw new Error(`Invalid ${fieldName}: expected non-empty identifier.`);
  }
  if (clean.includes("/") || clean.includes("\\") || clean.includes("..") || clean.includes("?") || clean.includes("#") || /[\x00-\x1f\x7f]/.test(clean)) {
    throw new Error(`Invalid ${fieldName}: forbidden path characters detected.`);
  }
  return encodeURIComponent(clean);
}
function redactApiTokens(text) {
  return String(text || "").replace(/\bnv_(?:live|test)_[A-Za-z0-9_-]+\b/g, "nv_***REDACTED***").replace(/\bzk_(?:live|test)_[A-Za-z0-9_-]+\b/g, "zk_***REDACTED***").replace(/\bpriv_(?:live|test)_[A-Za-z0-9_-]+\b/g, "priv_***REDACTED***").replace(/\bsk_(?:live|test)_[A-Za-z0-9_-]+\b/g, "sk_***REDACTED***").replace(/\bwhsec_[A-Za-z0-9_-]+\b/g, "whsec_***REDACTED***").replace(/\b(re|nx)_(?:(?:live|test)_)?[A-Za-z0-9_-]{8,}\b/g, "$1_***REDACTED***").replace(/\b(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g, "gh_***REDACTED***").replace(/\b(AKIA|ASIA)[0-9A-Z]{16}\b/g, "$1***REDACTED***").replace(/#k=[A-Za-z0-9_-]{8,}/g, "#k=***REDACTED***").replace(/(Bearer\s+)[A-Za-z0-9._~+/-]{16,}/gi, "$1***REDACTED***");
}
function readRuntimeEnv(key) {
  const g = globalThis;
  return g.process?.env?.[key];
}
function sanitizeIdempotencyKey(raw) {
  if (typeof raw !== "string") return null;
  const clean = raw.trim();
  if (!clean || clean.length > 256) return null;
  if (!/^[\x21-\x7E]+$/.test(clean)) return null;
  return clean;
}
function redactCreatedWebhookSecrets(payload, depth = 0) {
  if (depth > 8 || !payload || typeof payload !== "object") return payload;
  if (Array.isArray(payload)) {
    return payload.map((item) => redactCreatedWebhookSecrets(item, depth + 1));
  }
  const obj = {};
  for (const [key, val] of Object.entries(payload)) {
    if ((key === "signing_secret" || key === "signingSecret" || key === "secret") && typeof val === "string" && val.length > 0) {
      obj[key] = "[REDACTED \u2014 view once in Console -> Webhooks]";
    } else if (val && typeof val === "object") {
      obj[key] = redactCreatedWebhookSecrets(val, depth + 1);
    } else {
      obj[key] = val;
    }
  }
  return obj;
}
var NULVEY_MCP_TOOLS = [
  {
    name: "nulvey_send_email",
    description: "Send a transactional email via POST /v1/emails. Wrap sensitive values in <secret>...</secret> tags to issue one-time encrypted links. Always pass `idempotency_key` on retries and test with `dry_run: true` first.",
    annotations: {
      title: "Send email",
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["from", "to", "subject"],
      properties: {
        from: { type: "string", description: "Verified sender address (e.g. hello@yourdomain.com)" },
        to: {
          anyOf: [{ type: "string" }, { type: "array", items: { type: "string" } }],
          description: "Recipient email address or list"
        },
        cc: {
          anyOf: [{ type: "string" }, { type: "array", items: { type: "string" } }],
          description: "Optional CC address or list"
        },
        bcc: {
          anyOf: [{ type: "string" }, { type: "array", items: { type: "string" } }],
          description: "Optional BCC address or list"
        },
        reply_to: {
          anyOf: [{ type: "string" }, { type: "array", items: { type: "string" } }],
          description: "Optional Reply-To address"
        },
        subject: { type: "string", description: "Email subject line" },
        html: { type: "string", description: "HTML email body (supports <secret>...</secret> tags)" },
        text: { type: "string", description: "Optional plain-text alternative" },
        tags: {
          type: "array",
          items: {
            type: "object",
            additionalProperties: false,
            required: ["name", "value"],
            properties: {
              name: { type: "string" },
              value: { type: "string" }
            }
          },
          description: "Optional metadata tags"
        },
        headers: {
          type: "object",
          additionalProperties: { type: "string" },
          description: "Optional custom MIME headers"
        },
        scheduled_at: {
          type: "string",
          description: "Optional ISO-8601 timestamp up to 30 days ahead"
        },
        idempotency_key: {
          type: "string",
          description: "Recommended 1-256 char ASCII key sent as Idempotency-Key to prevent duplicate sends on retry"
        },
        dry_run: { type: "boolean", description: "Validate and score without sending live email" }
      }
    }
  },
  {
    name: "nulvey_list_emails",
    description: "List recent email dispatches via GET /v1/emails with optional pagination cursor.",
    annotations: {
      title: "List emails",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        limit: { type: "number", minimum: 1, maximum: 100, description: "Max rows (default 25)" },
        cursor: { type: "string", description: "Opaque pagination cursor from prior response" },
        direction: { type: "string", enum: ["sending", "receiving"] }
      }
    }
  },
  {
    name: "nulvey_get_email",
    description: "Inspect delivery metadata for one email via GET /v1/emails/:id.",
    annotations: {
      title: "Get email status",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["emailId"],
      properties: {
        emailId: { type: "string", description: "Email ID (e.g. em_... or re_...)" }
      }
    }
  },
  {
    name: "nulvey_cancel_email",
    description: "Cancel a scheduled email before dispatch via POST /v1/emails/:id/cancel.",
    annotations: {
      title: "Cancel scheduled email",
      readOnlyHint: false,
      destructiveHint: true,
      idempotentHint: true,
      openWorldHint: false
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["emailId"],
      properties: {
        emailId: { type: "string", description: "Scheduled email ID" }
      }
    }
  },
  {
    name: "nulvey_analyze_deliverability",
    description: "Run in-memory deliverability checks (102 KB Gmail clip check, no-reply check, link domain alignment, OTP tracking conflict, DMARC) via POST /v1/emails/analyze without storing body bytes.",
    annotations: {
      title: "Analyze deliverability",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["subject"],
      properties: {
        from: { type: "string" },
        to: { anyOf: [{ type: "string" }, { type: "array", items: { type: "string" } }] },
        reply_to: { anyOf: [{ type: "string" }, { type: "array", items: { type: "string" } }] },
        subject: { type: "string" },
        html: { type: "string" },
        text: { type: "string" }
      }
    }
  },
  {
    name: "nulvey_get_metrics",
    description: "Fetch workspace deliverability, bounce, complaint, and recommendation metrics from GET /v1/emails/metrics.",
    annotations: {
      title: "Get metrics",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        days: { type: "number", minimum: 1, maximum: 90, description: "Lookback window in days (default 15)" },
        domain: { type: "string", description: "Optional domain filter (e.g. mail.yourdomain.com)" },
        groupBy: { type: "string", enum: ["day", "domain"] }
      }
    }
  },
  {
    name: "nulvey_list_logs",
    description: "Query developer API request logs (excluding internal console/billing plumbing) via GET /v1/logs.",
    annotations: {
      title: "List API logs",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        type: { type: "string", enum: ["all", "email_send", "inbound", "webhook", "vault", "api"] },
        method: { type: "string", enum: ["GET", "POST", "PUT", "PATCH", "DELETE"] },
        status: { type: "string", description: "Filter by 2xx, 4xx, or exact 3-digit HTTP status code" },
        q: { type: "string", description: "Search query matching endpoint, ID, key name, or email ID" },
        limit: { type: "number", minimum: 1, maximum: 100 },
        cursor: { type: "string" }
      }
    }
  },
  {
    name: "nulvey_list_domains",
    description: "List sending domains and verification status via GET /v1/domains.",
    annotations: {
      title: "List domains",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {}
    }
  },
  {
    name: "nulvey_add_domain",
    description: "Register a new sending domain and generate DNS verification records via POST /v1/domains.",
    annotations: {
      title: "Add domain",
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: false
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["name"],
      properties: {
        name: { type: "string", description: "Sending domain or subdomain (e.g. mail.yourdomain.com)" },
        region: { type: "string", description: "Optional BYOSES region override" }
      }
    }
  },
  {
    name: "nulvey_verify_domain",
    description: "Trigger live DNS verification (DKIM, SPF, Return-Path MX) via POST /v1/domains/:id/verify.",
    annotations: {
      title: "Verify domain DNS",
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["domainId"],
      properties: {
        domainId: { type: "string", description: "Domain ID returned by nulvey_list_domains or nulvey_add_domain" }
      }
    }
  },
  {
    name: "nulvey_get_domain_recommendations",
    description: "Inspect DMARC, SPF, DKIM, subdomain, and tracking recommendations for a domain via GET /v1/domains/:id/recommendations.",
    annotations: {
      title: "Domain recommendations",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["domainId"],
      properties: {
        domainId: { type: "string", description: "Domain ID or domain name" }
      }
    }
  },
  {
    name: "nulvey_list_webhooks",
    description: "List configured webhook endpoints via GET /v1/webhooks.",
    annotations: {
      title: "List webhooks",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {}
    }
  },
  {
    name: "nulvey_create_webhook",
    description: "Register an HTTPS webhook endpoint via POST /v1/webhooks. Signing secrets are redacted from MCP responses; retrieve the secret directly in the Nulvey console.",
    annotations: {
      title: "Create webhook",
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: true
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["endpoint"],
      properties: {
        endpoint: { type: "string", description: "HTTPS destination URL" },
        events: {
          type: "array",
          items: { type: "string" },
          description: "Event types (defaults to sent, delivered, bounced, complained)"
        }
      }
    }
  },
  {
    name: "nulvey_list_webhook_deliveries",
    description: "List recent webhook delivery attempts for an endpoint via GET /v1/webhooks/:id/deliveries.",
    annotations: {
      title: "List webhook deliveries",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["webhookId"],
      properties: {
        webhookId: { type: "string", description: "Webhook endpoint ID" }
      }
    }
  },
  {
    name: "nulvey_replay_webhook_delivery",
    description: "Replay a failed webhook delivery with fresh HMAC-SHA256 signing via POST /v1/webhooks/:id/deliveries/:deliveryId/replay.",
    annotations: {
      title: "Replay webhook delivery",
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: true
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["webhookId", "deliveryId"],
      properties: {
        webhookId: { type: "string", description: "Webhook endpoint ID" },
        deliveryId: { type: "string", description: "Delivery attempt ID" }
      }
    }
  },
  {
    name: "nulvey_list_suppressions",
    description: "List suppressed recipient addresses (bounces, complaints, manual) via GET /v1/suppressions.",
    annotations: {
      title: "List suppressions",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {}
    }
  },
  {
    name: "nulvey_add_suppression",
    description: "Add an email address to the workspace suppression list via POST /v1/suppressions.",
    annotations: {
      title: "Add suppression",
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["email"],
      properties: {
        email: { type: "string", description: "Recipient email address to suppress" },
        reason: { type: "string", description: "Optional suppression reason" }
      }
    }
  },
  {
    name: "nulvey_remove_suppression",
    description: "Remove an email address from the workspace suppression list via DELETE /v1/suppressions/:email.",
    annotations: {
      title: "Remove suppression",
      readOnlyHint: false,
      destructiveHint: true,
      idempotentHint: true,
      openWorldHint: false
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["email"],
      properties: {
        email: { type: "string", description: "Suppressed email address to remove" }
      }
    }
  },
  {
    name: "nulvey_list_templates",
    description: "List available paid Pro email templates (metadata and variable names only; requires recurring paid plan and `templates:read` or `full_access` key) via GET /v1/templates.",
    annotations: {
      title: "List Pro templates",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {}
    }
  },
  {
    name: "nulvey_get_template",
    description: "Fetch one paid Pro email template (HTML, plain text, React Email TSX, variable schema, and agent instructions) via GET /v1/templates/:slug. Rate-limited per workspace.",
    annotations: {
      title: "Get Pro template",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["slug"],
      properties: {
        slug: { type: "string", description: "Template slug from nulvey_list_templates (e.g. otp-security-code)" },
        format: {
          type: "string",
          enum: ["all", "html", "react_email", "text"],
          description: "Optional output format subset (defaults to all)"
        }
      }
    }
  },
  {
    name: "nulvey_render_template",
    description: "Safely render a paid Pro email template server-side with strict variable validation, HTML escaping, HTTPS URL checks, and anti-abuse scanning via POST /v1/templates/:slug/render.",
    annotations: {
      title: "Render Pro template",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["slug", "variables"],
      properties: {
        slug: { type: "string", description: "Template slug from nulvey_list_templates" },
        variables: {
          type: "object",
          additionalProperties: { type: "string" },
          description: "Map of template variable keys to string values"
        },
        from: { type: "string", description: "Optional sender address for anti-abuse domain checks" },
        format: {
          type: "string",
          enum: ["all", "html", "text"],
          description: "Optional output format subset (defaults to all)"
        }
      }
    }
  },
  // --- Emails: batch & scheduling ---
  {
    name: "nulvey_send_batch",
    description: "Send 1\u2013100 transactional emails in one batch via POST /v1/emails/batch. Supports <secret> tags and optional idempotency_key. Test with dry_run: true on items first.",
    annotations: {
      title: "Send batch emails",
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["emails"],
      properties: {
        emails: {
          type: "array",
          minItems: 1,
          maxItems: 100,
          description: "Array of email objects (from, to, subject, html/text, optional execution_guard.dry_run)",
          items: { type: "object" }
        },
        idempotency_key: { type: "string", description: "Optional idempotency key (1\u2013256 printable ASCII chars)" }
      }
    }
  },
  {
    name: "nulvey_reschedule_email",
    description: "Update scheduled_at on a queued scheduled email via PATCH /v1/emails/:id (up to 30 days ahead).",
    annotations: {
      title: "Reschedule email",
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["emailId", "scheduled_at"],
      properties: {
        emailId: { type: "string", description: "Scheduled email identifier" },
        scheduled_at: { type: "string", description: "ISO-8601 future timestamp (<= 30 days)" }
      }
    }
  },
  // --- One-time <secret> vaults (peek & revoke only; never reveal secret into LLM context) ---
  {
    name: "nulvey_peek_vault",
    description: "Non-destructive status check for a <secret> vault via GET /v1/vault/:id?peek=1. Safe for scanners and never burns or reveals the secret.",
    annotations: {
      title: "Peek secret vault status",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["vaultId"],
      properties: {
        vaultId: { type: "string", description: "Vault identifier (never pass URL #k= fragment keys)" }
      }
    }
  },
  {
    name: "nulvey_revoke_vault",
    description: "Sender kill-switch: immediately destroy an unopened <secret> vault via DELETE /v1/vault/:id.",
    annotations: {
      title: "Revoke secret vault",
      readOnlyHint: false,
      destructiveHint: true,
      idempotentHint: true,
      openWorldHint: false
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["vaultId"],
      properties: {
        vaultId: { type: "string", description: "Vault identifier to revoke" }
      }
    }
  },
  // --- Domains: inspect, update, force-refresh, delete ---
  {
    name: "nulvey_get_domain",
    description: "Fetch full details and DNS records for one sending domain via GET /v1/domains/:id.",
    annotations: {
      title: "Get domain",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["domainId"],
      properties: {
        domainId: { type: "string", description: "Domain identifier" }
      }
    }
  },
  {
    name: "nulvey_update_domain",
    description: "Update privacy_retention_mode, TLS enforcement, or tracking settings on a domain via PATCH /v1/domains/:id.",
    annotations: {
      title: "Update domain settings",
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["domainId"],
      properties: {
        domainId: { type: "string", description: "Domain identifier" },
        privacy_retention_mode: { type: "string", description: "e.g. zero_knowledge, metadata_only, 24h, 7d, 30d" },
        tls: { type: "string", enum: ["enforced", "opportunistic"] },
        open_tracking: { type: "boolean" },
        click_tracking: { type: "boolean" }
      }
    }
  },
  {
    name: "nulvey_force_refresh_dns",
    description: "Bypass resolver TTL caching and re-verify DNS records via POST /v1/domains/:id/force-refresh-dns.",
    annotations: {
      title: "Force refresh domain DNS",
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["domainId"],
      properties: {
        domainId: { type: "string", description: "Domain identifier" }
      }
    }
  },
  {
    name: "nulvey_delete_domain",
    description: "Remove a sending domain from the workspace via DELETE /v1/domains/:id. Confirm with the user before deleting verified production domains.",
    annotations: {
      title: "Delete domain",
      readOnlyHint: false,
      destructiveHint: true,
      idempotentHint: true,
      openWorldHint: false
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["domainId"],
      properties: {
        domainId: { type: "string", description: "Domain identifier to remove" }
      }
    }
  },
  // --- Webhooks: test & delete ---
  {
    name: "nulvey_test_webhook",
    description: "Dispatch a synthetic signed test event to a webhook endpoint via POST /v1/webhooks/:id/test.",
    annotations: {
      title: "Send webhook test event",
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: true
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["webhookId"],
      properties: {
        webhookId: { type: "string", description: "Webhook identifier" }
      }
    }
  },
  {
    name: "nulvey_delete_webhook",
    description: "Delete a webhook endpoint via DELETE /v1/webhooks/:id.",
    annotations: {
      title: "Delete webhook",
      readOnlyHint: false,
      destructiveHint: true,
      idempotentHint: true,
      openWorldHint: false
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["webhookId"],
      properties: {
        webhookId: { type: "string", description: "Webhook identifier to delete" }
      }
    }
  },
  // --- Audiences & Contacts ---
  {
    name: "nulvey_list_audiences",
    description: "List subscriber audiences/segments with contact counts via GET /v1/audiences.",
    annotations: {
      title: "List audiences",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        limit: { type: "number", description: "Max records (1\u2013100)" },
        cursor: { type: "string" }
      }
    }
  },
  {
    name: "nulvey_create_audience",
    description: "Create a named subscriber audience segment via POST /v1/audiences.",
    annotations: {
      title: "Create audience",
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: false
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["name"],
      properties: {
        name: { type: "string", description: "Audience name (e.g. Product Updates)" }
      }
    }
  },
  {
    name: "nulvey_delete_audience",
    description: "Delete an audience segment via DELETE /v1/audiences/:id.",
    annotations: {
      title: "Delete audience",
      readOnlyHint: false,
      destructiveHint: true,
      idempotentHint: true,
      openWorldHint: false
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["audienceId"],
      properties: {
        audienceId: { type: "string", description: "Audience identifier" }
      }
    }
  },
  {
    name: "nulvey_list_contacts",
    description: "List contacts in an audience via GET /v1/audiences/:audienceId/contacts.",
    annotations: {
      title: "List contacts",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["audienceId"],
      properties: {
        audienceId: { type: "string" },
        limit: { type: "number", description: "Max records (1\u2013100)" },
        cursor: { type: "string" }
      }
    }
  },
  {
    name: "nulvey_upsert_contact",
    description: "Add or update a contact in an audience via POST /v1/audiences/:audienceId/contacts.",
    annotations: {
      title: "Add or update contact",
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["audienceId", "email"],
      properties: {
        audienceId: { type: "string" },
        email: { type: "string" },
        first_name: { type: "string" },
        last_name: { type: "string" },
        unsubscribed: { type: "boolean" }
      }
    }
  },
  {
    name: "nulvey_update_contact",
    description: "Update contact fields or unsubscribed state via PATCH /v1/audiences/:audienceId/contacts/:idOrEmail.",
    annotations: {
      title: "Update contact",
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["audienceId", "contactIdOrEmail"],
      properties: {
        audienceId: { type: "string" },
        contactIdOrEmail: { type: "string" },
        first_name: { type: "string" },
        last_name: { type: "string" },
        unsubscribed: { type: "boolean" }
      }
    }
  },
  {
    name: "nulvey_delete_contact",
    description: "Remove a contact from an audience via DELETE /v1/audiences/:audienceId/contacts/:idOrEmail.",
    annotations: {
      title: "Delete contact",
      readOnlyHint: false,
      destructiveHint: true,
      idempotentHint: true,
      openWorldHint: false
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["audienceId", "contactIdOrEmail"],
      properties: {
        audienceId: { type: "string" },
        contactIdOrEmail: { type: "string" }
      }
    }
  },
  // --- Broadcasts ---
  {
    name: "nulvey_list_broadcasts",
    description: "List broadcast campaigns and delivery counts via GET /v1/broadcasts.",
    annotations: {
      title: "List broadcasts",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        limit: { type: "number", description: "Max records (1\u2013100)" },
        cursor: { type: "string" }
      }
    }
  },
  {
    name: "nulvey_create_broadcast",
    description: "Create a broadcast draft targeting an audience via POST /v1/broadcasts (does not send until nulvey_send_broadcast is called).",
    annotations: {
      title: "Create broadcast draft",
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: false
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["audience_id", "from", "subject"],
      properties: {
        audience_id: { type: "string" },
        name: { type: "string" },
        from: { type: "string" },
        reply_to: { type: "string" },
        subject: { type: "string" },
        html: { type: "string" },
        text: { type: "string" }
      }
    }
  },
  {
    name: "nulvey_send_broadcast",
    description: "Send a broadcast campaign to all subscribed, non-suppressed contacts via POST /v1/broadcasts/:id/send. Always confirm with the user before sending.",
    annotations: {
      title: "Send broadcast campaign",
      readOnlyHint: false,
      destructiveHint: true,
      idempotentHint: false,
      openWorldHint: true
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["broadcastId"],
      properties: {
        broadcastId: { type: "string", description: "Broadcast campaign identifier" }
      }
    }
  },
  {
    name: "nulvey_delete_broadcast",
    description: "Delete a draft or archived broadcast via DELETE /v1/broadcasts/:id.",
    annotations: {
      title: "Delete broadcast",
      readOnlyHint: false,
      destructiveHint: true,
      idempotentHint: true,
      openWorldHint: false
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["broadcastId"],
      properties: {
        broadcastId: { type: "string" }
      }
    }
  }
];
var NULVEY_MCP_RESOURCES = [
  {
    uri: "nulvey://workspace/domains",
    name: "Workspace domains",
    description: "Live sending domains, DKIM/SPF verification state, and DNS records.",
    mimeType: "application/json"
  },
  {
    uri: "nulvey://workspace/metrics",
    name: "Deliverability metrics (15d)",
    description: "Delivery, bounce, complaint, and recommendation telemetry.",
    mimeType: "application/json"
  },
  {
    uri: "nulvey://workspace/logs",
    name: "Recent API logs",
    description: "Latest 25 developer API requests and test runs (excludes internal console/billing traffic).",
    mimeType: "application/json"
  },
  {
    uri: "nulvey://workspace/webhooks",
    name: "Webhook endpoints",
    description: "Configured webhook destinations and subscribed event types (secrets redacted).",
    mimeType: "application/json"
  },
  {
    uri: "nulvey://workspace/suppressions",
    name: "Suppression list",
    description: "Hard-bounced, complained, and manually suppressed recipients.",
    mimeType: "application/json"
  },
  {
    uri: "nulvey://workspace/audiences",
    name: "Subscriber audiences",
    description: "Configured audience segments and subscriber counts.",
    mimeType: "application/json"
  },
  {
    uri: "nulvey://workspace/broadcasts",
    name: "Broadcast campaigns",
    description: "Draft, scheduled, and sent broadcast campaigns.",
    mimeType: "application/json"
  },
  {
    uri: "nulvey://workspace/templates",
    name: "Production email templates",
    description: "Built-in Pro email template catalog metadata (paid recurring plans).",
    mimeType: "application/json"
  },
  {
    uri: "nulvey://docs/setup",
    name: "Nulvey integration contract",
    description: "Core security invariants, <secret> syntax, idempotency, and retry rules.",
    mimeType: "text/markdown"
  }
];
var NULVEY_SETUP_RESOURCE_MD = `# Nulvey MCP Integration Contract

- **Remote endpoint:** \`https://nulvey-api.nexatools.in/mcp\` (Streamable HTTP, Bearer \`NULVEY_API_KEY\`)
- **Zero-body retention:** Email bodies are cleared after dispatch by default and omitted from logs.
- **One-time secrets:** Wrap sensitive OTPs, recovery tokens, or API keys in \`<secret>...</secret>\`. Decryption keys live strictly in the URL \`#k=\` fragment.
- **Idempotency:** Pass \`idempotency_key\` on \`nulvey_send_email\` (or \`Idempotency-Key\` on \`POST /v1/emails\`) so retries never double-send.
- **Safe testing:** Use \`dry_run: true\` or a test-mode key first, and run \`nulvey_analyze_deliverability\` before live sending.
- **Retry policy:** Retry only timeouts, \`429\` (respect \`Retry-After\`), and \`5xx\`. Never retry \`401\`, \`403\`, or \`422\`.
- **Full guide:** https://nulvey.nexatools.in/setup.md
`;
var NULVEY_MCP_PROMPTS = [
  {
    name: "setup-domain-and-send",
    description: "Guide domain registration, DNS verification, deliverability lint, and first dry-run send.",
    arguments: [
      { name: "domain", description: "Sending subdomain (e.g. mail.yourdomain.com)", required: true },
      { name: "sender", description: "Sender email address (e.g. auth@mail.yourdomain.com)", required: true }
    ]
  },
  {
    name: "audit-deliverability",
    description: "Inspect metrics, DNS recommendations, recent error logs, and suppression hygiene.",
    arguments: [
      { name: "domain", description: "Optional domain filter", required: false },
      { name: "days", description: "Lookback window in days (default 15)", required: false }
    ]
  },
  {
    name: "send-secret-email",
    description: "Draft and dry-run a transactional email containing a one-time <secret> link safely.",
    arguments: [
      { name: "from", description: "Verified sender address", required: true },
      { name: "to", description: "Recipient email address", required: true },
      { name: "subject", description: "Email subject line", required: true }
    ]
  },
  {
    name: "launch-broadcast",
    description: "Audit audience hygiene, draft a broadcast, lint HTML, and prepare for confirmed send.",
    arguments: [
      { name: "audienceId", description: "Target audience identifier", required: true },
      { name: "from", description: "Verified sender address", required: true },
      { name: "subject", description: "Broadcast subject line", required: true }
    ]
  },
  {
    name: "debug-webhook-delivery",
    description: "Inspect webhook delivery logs, diagnose signature or HTTP failures, and replay cleanly.",
    arguments: [
      { name: "webhookId", description: "Webhook identifier to inspect", required: true }
    ]
  },
  {
    name: "rotate-domain-dns",
    description: "Inspect domain DNS health, force-refresh records, and verify alignment after DNS updates.",
    arguments: [
      { name: "domainId", description: "Domain identifier to check", required: true }
    ]
  }
];
function toolSuccess(data) {
  const safeText = redactApiTokens(JSON.stringify(data, null, 2));
  let structuredContent;
  try {
    const parsed = JSON.parse(safeText);
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      structuredContent = parsed;
    } else if (Array.isArray(parsed)) {
      structuredContent = { items: parsed };
    }
  } catch {
  }
  return {
    content: [{ type: "text", text: safeText }],
    ...structuredContent ? { structuredContent } : {}
  };
}
function toolError(message) {
  return {
    isError: true,
    content: [{ type: "text", text: redactApiTokens(message) }]
  };
}
function isPlainJsonRpcObject(value) {
  return Boolean(value && typeof value === "object" && !Array.isArray(value));
}
function createNulveyMcpServer(config = {}) {
  const apiKey = String(
    config.apiKey ?? readRuntimeEnv("NULVEY_API_KEY") ?? readRuntimeEnv("ZEROSEND_API_KEY") ?? ""
  ).trim();
  const baseUrl = resolveSafeNulveyApiBaseUrl(
    config.baseUrl ?? readRuntimeEnv("NULVEY_API_BASE_URL") ?? readRuntimeEnv("ZEROSEND_API_BASE_URL")
  );
  const fetchFn = config.fetchImpl ?? globalThis.fetch;
  async function callNulveyApi(method, pathname, body, extraHeaders, callOptions) {
    if (!callOptions?.omitAuth && !apiKey && !config.rawApiKeyHeader) {
      throw new Error(
        "Missing NULVEY_API_KEY environment variable. Set a scoped Nulvey API key before invoking tools."
      );
    }
    const headers = {
      Accept: "application/json",
      ...config.requestHeaders || {},
      ...extraHeaders || {}
    };
    if (!callOptions?.omitAuth) {
      if (apiKey) {
        headers.Authorization = `Bearer ${apiKey}`;
      } else if (config.rawApiKeyHeader) {
        headers["x-api-key"] = config.rawApiKeyHeader;
      }
    }
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
    const init = {
      method,
      headers,
      redirect: "manual",
      signal: controller.signal
    };
    if (method === "POST" || method === "PATCH") {
      headers["Content-Type"] = "application/json";
      init.body = JSON.stringify(body ?? {});
    }
    let response;
    let rawText = "";
    try {
      response = await fetchFn(`${baseUrl}${pathname}`, init);
      if (response.status >= 300 && response.status < 400) {
        throw new Error(`Nulvey API returned unexpected redirect HTTP ${response.status}. Refusing to follow redirect.`);
      }
      rawText = await response.text();
    } finally {
      clearTimeout(timer);
    }
    let parsed = rawText;
    try {
      parsed = rawText ? JSON.parse(rawText) : {};
    } catch {
    }
    if (!response.ok) {
      const detail = typeof parsed === "object" && parsed && "error" in parsed ? JSON.stringify(parsed.error) : String(parsed || response.statusText);
      throw new Error(`Nulvey API HTTP ${response.status}: ${redactApiTokens(detail)}`);
    }
    return parsed;
  }
  async function executeTool(name, rawArgs = {}) {
    const normalizedName = name.startsWith("zerosend_") ? `nulvey_${name.slice("zerosend_".length)}` : name;
    try {
      switch (normalizedName) {
        case "nulvey_send_email": {
          const from = String(rawArgs.from || "").trim();
          const subject = String(rawArgs.subject || "").trim();
          const toRaw = Array.isArray(rawArgs.to) ? rawArgs.to : [rawArgs.to];
          const to = toRaw.map((v) => String(v || "").trim()).filter(Boolean);
          if (!from || to.length === 0 || !subject) {
            return toolError("Required arguments: from, to, and subject must be non-empty.");
          }
          const payload = { from, to, subject };
          if (typeof rawArgs.html === "string") payload.html = rawArgs.html;
          if (typeof rawArgs.text === "string") payload.text = rawArgs.text;
          if (rawArgs.cc !== void 0) payload.cc = rawArgs.cc;
          if (rawArgs.bcc !== void 0) payload.bcc = rawArgs.bcc;
          if (rawArgs.reply_to !== void 0) payload.reply_to = rawArgs.reply_to;
          if (Array.isArray(rawArgs.tags)) payload.tags = rawArgs.tags;
          if (rawArgs.headers && typeof rawArgs.headers === "object" && !Array.isArray(rawArgs.headers)) {
            payload.headers = rawArgs.headers;
          }
          if (typeof rawArgs.scheduled_at === "string" && rawArgs.scheduled_at.trim()) {
            payload.scheduled_at = rawArgs.scheduled_at.trim();
          }
          if (typeof rawArgs.dry_run === "boolean") {
            payload.execution_guard = { dry_run: rawArgs.dry_run };
          }
          const idemKey = sanitizeIdempotencyKey(rawArgs.idempotency_key);
          if (rawArgs.idempotency_key !== void 0 && !idemKey) {
            return toolError("Invalid idempotency_key: expected 1-256 printable ASCII characters without spaces.");
          }
          return toolSuccess(
            await callNulveyApi(
              "POST",
              "/v1/emails",
              payload,
              idemKey ? { "Idempotency-Key": idemKey } : void 0
            )
          );
        }
        case "nulvey_list_emails": {
          const qs = new URLSearchParams();
          if (rawArgs.limit !== void 0) {
            qs.set("limit", String(Math.min(100, Math.max(1, Math.round(Number(rawArgs.limit) || 25)))));
          }
          if (typeof rawArgs.cursor === "string" && rawArgs.cursor.trim()) {
            qs.set("cursor", rawArgs.cursor.trim());
          }
          if (rawArgs.direction === "sending" || rawArgs.direction === "receiving") {
            qs.set("direction", rawArgs.direction);
          }
          const suffix = qs.toString() ? `?${qs.toString()}` : "";
          return toolSuccess(await callNulveyApi("GET", `/v1/emails${suffix}`));
        }
        case "nulvey_get_email": {
          const emailId = validateSafeResourceId(rawArgs.emailId, "emailId");
          return toolSuccess(await callNulveyApi("GET", `/v1/emails/${emailId}`));
        }
        case "nulvey_cancel_email": {
          const emailId = validateSafeResourceId(rawArgs.emailId, "emailId");
          return toolSuccess(await callNulveyApi("POST", `/v1/emails/${emailId}/cancel`, {}));
        }
        case "nulvey_analyze_deliverability": {
          const subject = String(rawArgs.subject || "").trim();
          if (!subject) {
            return toolError("Required argument: subject must be non-empty.");
          }
          return toolSuccess(
            await callNulveyApi("POST", "/v1/emails/analyze", {
              from: rawArgs.from,
              to: rawArgs.to,
              reply_to: rawArgs.reply_to,
              subject,
              html: rawArgs.html,
              text: rawArgs.text
            })
          );
        }
        case "nulvey_get_metrics": {
          const qs = new URLSearchParams();
          if (rawArgs.days !== void 0) {
            const clampedDays = Math.min(90, Math.max(1, Math.round(Number(rawArgs.days) || 15)));
            qs.set("days", String(clampedDays));
          }
          if (typeof rawArgs.domain === "string" && rawArgs.domain.trim()) {
            qs.set("domain", rawArgs.domain.trim().toLowerCase());
          }
          if (rawArgs.groupBy === "day" || rawArgs.groupBy === "domain") {
            qs.set("groupBy", rawArgs.groupBy);
          }
          const suffix = qs.toString() ? `?${qs.toString()}` : "";
          return toolSuccess(await callNulveyApi("GET", `/v1/emails/metrics${suffix}`));
        }
        case "nulvey_list_logs": {
          const qs = new URLSearchParams();
          if (typeof rawArgs.type === "string" && rawArgs.type !== "all") qs.set("type", rawArgs.type);
          if (typeof rawArgs.method === "string" && rawArgs.method.trim()) {
            qs.set("method", rawArgs.method.trim().toUpperCase());
          }
          if (typeof rawArgs.status === "string" && rawArgs.status.trim()) {
            qs.set("status", rawArgs.status.trim().toLowerCase());
          }
          if (typeof rawArgs.q === "string" && rawArgs.q.trim()) {
            qs.set("q", rawArgs.q.trim());
          }
          if (rawArgs.limit !== void 0) {
            qs.set("limit", String(Math.min(100, Math.max(1, Math.round(Number(rawArgs.limit) || 25)))));
          }
          if (typeof rawArgs.cursor === "string" && rawArgs.cursor.trim()) {
            qs.set("cursor", rawArgs.cursor.trim());
          }
          const suffix = qs.toString() ? `?${qs.toString()}` : "";
          return toolSuccess(await callNulveyApi("GET", `/v1/logs${suffix}`));
        }
        case "nulvey_list_domains": {
          return toolSuccess(await callNulveyApi("GET", "/v1/domains"));
        }
        case "nulvey_add_domain": {
          const domainName = String(rawArgs.name || "").trim().toLowerCase();
          if (!domainName || !domainName.includes(".")) {
            return toolError("Required argument: valid domain `name` (e.g. mail.yourdomain.com).");
          }
          const payload = { name: domainName };
          if (typeof rawArgs.region === "string" && rawArgs.region.trim()) {
            payload.region = rawArgs.region.trim();
          }
          return toolSuccess(await callNulveyApi("POST", "/v1/domains", payload));
        }
        case "nulvey_verify_domain": {
          const domainId = validateSafeResourceId(rawArgs.domainId, "domainId");
          return toolSuccess(await callNulveyApi("POST", `/v1/domains/${domainId}/verify`, {}));
        }
        case "nulvey_get_domain_recommendations": {
          const domainId = validateSafeResourceId(rawArgs.domainId, "domainId");
          return toolSuccess(await callNulveyApi("GET", `/v1/domains/${domainId}/recommendations`));
        }
        case "nulvey_list_webhooks": {
          return toolSuccess(await callNulveyApi("GET", "/v1/webhooks"));
        }
        case "nulvey_create_webhook": {
          const endpoint = String(rawArgs.endpoint || "").trim();
          if (!endpoint || !/^https:\/\//i.test(endpoint)) {
            return toolError("Required argument: valid HTTPS `endpoint` URL.");
          }
          const payload = { endpoint };
          if (Array.isArray(rawArgs.events) && rawArgs.events.length > 0) {
            payload.events = rawArgs.events;
          }
          const created = await callNulveyApi("POST", "/v1/webhooks", payload);
          return toolSuccess(redactCreatedWebhookSecrets(created));
        }
        case "nulvey_list_webhook_deliveries": {
          const webhookId = validateSafeResourceId(rawArgs.webhookId, "webhookId");
          return toolSuccess(await callNulveyApi("GET", `/v1/webhooks/${webhookId}/deliveries`));
        }
        case "nulvey_replay_webhook_delivery": {
          const webhookId = validateSafeResourceId(rawArgs.webhookId, "webhookId");
          const deliveryId = validateSafeResourceId(rawArgs.deliveryId, "deliveryId");
          return toolSuccess(
            await callNulveyApi(
              "POST",
              `/v1/webhooks/${webhookId}/deliveries/${deliveryId}/replay`,
              {}
            )
          );
        }
        case "nulvey_list_suppressions": {
          return toolSuccess(await callNulveyApi("GET", "/v1/suppressions"));
        }
        case "nulvey_add_suppression": {
          const email = String(rawArgs.email || "").trim().toLowerCase();
          if (!email || !email.includes("@")) {
            return toolError("Required argument: valid `email` address.");
          }
          const payload = { email };
          if (typeof rawArgs.reason === "string" && rawArgs.reason.trim()) {
            payload.reason = rawArgs.reason.trim();
          }
          return toolSuccess(await callNulveyApi("POST", "/v1/suppressions", payload));
        }
        case "nulvey_remove_suppression": {
          const email = validateSafeResourceId(String(rawArgs.email || "").trim().toLowerCase(), "email");
          return toolSuccess(await callNulveyApi("DELETE", `/v1/suppressions/${email}`));
        }
        case "nulvey_list_templates": {
          return toolSuccess(await callNulveyApi("GET", "/v1/templates"));
        }
        case "nulvey_get_template": {
          const slug = validateSafeResourceId(rawArgs.slug, "slug");
          let suffix = "";
          if (rawArgs.format !== void 0) {
            const fmt = String(rawArgs.format).trim().toLowerCase();
            if (!["all", "html", "react_email", "text"].includes(fmt)) {
              return toolError("Invalid format: expected all, html, react_email, or text.");
            }
            suffix = `?format=${encodeURIComponent(fmt)}`;
          }
          return toolSuccess(await callNulveyApi("GET", `/v1/templates/${slug}${suffix}`));
        }
        case "nulvey_render_template": {
          const slug = validateSafeResourceId(rawArgs.slug, "slug");
          if (!rawArgs.variables || typeof rawArgs.variables !== "object" || Array.isArray(rawArgs.variables)) {
            return toolError("Required argument: variables must be an object of string values.");
          }
          const payload = { variables: rawArgs.variables };
          if (typeof rawArgs.from === "string" && rawArgs.from.trim()) {
            payload.from = rawArgs.from.trim();
          }
          if (rawArgs.format !== void 0) {
            const fmt = String(rawArgs.format).trim().toLowerCase();
            if (!["all", "html", "text"].includes(fmt)) {
              return toolError("Invalid format: expected all, html, or text.");
            }
            payload.format = fmt;
          }
          return toolSuccess(
            await callNulveyApi("POST", `/v1/templates/${slug}/render`, payload)
          );
        }
        case "nulvey_send_batch": {
          const emails = rawArgs.emails;
          if (!Array.isArray(emails) || emails.length === 0 || emails.length > 100) {
            return toolError("Required argument: emails must be an array of 1\u2013100 email objects.");
          }
          const extraHeaders = {};
          const idem = sanitizeIdempotencyKey(rawArgs.idempotency_key);
          if (rawArgs.idempotency_key !== void 0 && !idem) {
            return toolError("Invalid idempotency_key: must be 1\u2013256 printable ASCII chars without spaces.");
          }
          if (idem) extraHeaders["Idempotency-Key"] = idem;
          return toolSuccess(await callNulveyApi("POST", "/v1/emails/batch", emails, extraHeaders));
        }
        case "nulvey_reschedule_email": {
          const emailId = validateSafeResourceId(rawArgs.emailId, "emailId");
          const scheduledAt = String(rawArgs.scheduled_at || "").trim();
          if (!scheduledAt) return toolError("Required argument: scheduled_at ISO-8601 timestamp.");
          return toolSuccess(
            await callNulveyApi("PATCH", `/v1/emails/${emailId}`, { scheduled_at: scheduledAt })
          );
        }
        case "nulvey_peek_vault": {
          const vaultId = validateSafeResourceId(rawArgs.vaultId, "vaultId");
          return toolSuccess(
            await callNulveyApi("GET", `/v1/vault/${vaultId}?peek=1`, void 0, void 0, {
              omitAuth: true
            })
          );
        }
        case "nulvey_revoke_vault": {
          const vaultId = validateSafeResourceId(rawArgs.vaultId, "vaultId");
          return toolSuccess(await callNulveyApi("DELETE", `/v1/vault/${vaultId}`));
        }
        case "nulvey_get_domain": {
          const domainId = validateSafeResourceId(rawArgs.domainId, "domainId");
          return toolSuccess(await callNulveyApi("GET", `/v1/domains/${domainId}`));
        }
        case "nulvey_update_domain": {
          const domainId = validateSafeResourceId(rawArgs.domainId, "domainId");
          const payload = {};
          if (typeof rawArgs.privacy_retention_mode === "string") {
            payload.privacy_retention_mode = rawArgs.privacy_retention_mode.trim();
          }
          if (rawArgs.tls === "enforced" || rawArgs.tls === "opportunistic") {
            payload.tls = rawArgs.tls;
          }
          if (typeof rawArgs.open_tracking === "boolean") payload.open_tracking = rawArgs.open_tracking;
          if (typeof rawArgs.click_tracking === "boolean") payload.click_tracking = rawArgs.click_tracking;
          return toolSuccess(await callNulveyApi("PATCH", `/v1/domains/${domainId}`, payload));
        }
        case "nulvey_force_refresh_dns": {
          const domainId = validateSafeResourceId(rawArgs.domainId, "domainId");
          return toolSuccess(await callNulveyApi("POST", `/v1/domains/${domainId}/force-refresh-dns`, {}));
        }
        case "nulvey_delete_domain": {
          const domainId = validateSafeResourceId(rawArgs.domainId, "domainId");
          return toolSuccess(await callNulveyApi("DELETE", `/v1/domains/${domainId}`));
        }
        case "nulvey_test_webhook": {
          const webhookId = validateSafeResourceId(rawArgs.webhookId, "webhookId");
          return toolSuccess(await callNulveyApi("POST", `/v1/webhooks/${webhookId}/test`, {}));
        }
        case "nulvey_delete_webhook": {
          const webhookId = validateSafeResourceId(rawArgs.webhookId, "webhookId");
          return toolSuccess(await callNulveyApi("DELETE", `/v1/webhooks/${webhookId}`));
        }
        case "nulvey_list_audiences": {
          const sp = new URLSearchParams();
          if (rawArgs.limit !== void 0) sp.set("limit", String(Math.min(100, Math.max(1, Math.round(Number(rawArgs.limit) || 25)))));
          if (typeof rawArgs.cursor === "string" && rawArgs.cursor.trim()) sp.set("cursor", rawArgs.cursor.trim());
          const qs = sp.toString();
          return toolSuccess(await callNulveyApi("GET", `/v1/audiences${qs ? `?${qs}` : ""}`));
        }
        case "nulvey_create_audience": {
          const name2 = String(rawArgs.name || "").trim();
          if (!name2) return toolError("Required argument: name must be non-empty.");
          return toolSuccess(await callNulveyApi("POST", "/v1/audiences", { name: name2 }));
        }
        case "nulvey_delete_audience": {
          const audienceId = validateSafeResourceId(rawArgs.audienceId, "audienceId");
          return toolSuccess(await callNulveyApi("DELETE", `/v1/audiences/${audienceId}`));
        }
        case "nulvey_list_contacts": {
          const audienceId = validateSafeResourceId(rawArgs.audienceId, "audienceId");
          const sp = new URLSearchParams();
          if (rawArgs.limit !== void 0) sp.set("limit", String(Math.min(100, Math.max(1, Math.round(Number(rawArgs.limit) || 25)))));
          if (typeof rawArgs.cursor === "string" && rawArgs.cursor.trim()) sp.set("cursor", rawArgs.cursor.trim());
          const qs = sp.toString();
          return toolSuccess(await callNulveyApi("GET", `/v1/audiences/${audienceId}/contacts${qs ? `?${qs}` : ""}`));
        }
        case "nulvey_upsert_contact": {
          const audienceId = validateSafeResourceId(rawArgs.audienceId, "audienceId");
          const email = String(rawArgs.email || "").trim().toLowerCase();
          if (!email || !email.includes("@")) return toolError("Required argument: valid email address.");
          const payload = { email };
          if (typeof rawArgs.first_name === "string") payload.first_name = rawArgs.first_name.trim();
          if (typeof rawArgs.last_name === "string") payload.last_name = rawArgs.last_name.trim();
          if (typeof rawArgs.unsubscribed === "boolean") payload.unsubscribed = rawArgs.unsubscribed;
          return toolSuccess(await callNulveyApi("POST", `/v1/audiences/${audienceId}/contacts`, payload));
        }
        case "nulvey_update_contact": {
          const audienceId = validateSafeResourceId(rawArgs.audienceId, "audienceId");
          const contactId = validateSafeResourceId(rawArgs.contactIdOrEmail, "contactIdOrEmail");
          const payload = {};
          if (typeof rawArgs.first_name === "string") payload.first_name = rawArgs.first_name.trim();
          if (typeof rawArgs.last_name === "string") payload.last_name = rawArgs.last_name.trim();
          if (typeof rawArgs.unsubscribed === "boolean") payload.unsubscribed = rawArgs.unsubscribed;
          return toolSuccess(await callNulveyApi("PATCH", `/v1/audiences/${audienceId}/contacts/${contactId}`, payload));
        }
        case "nulvey_delete_contact": {
          const audienceId = validateSafeResourceId(rawArgs.audienceId, "audienceId");
          const contactId = validateSafeResourceId(rawArgs.contactIdOrEmail, "contactIdOrEmail");
          return toolSuccess(await callNulveyApi("DELETE", `/v1/audiences/${audienceId}/contacts/${contactId}`));
        }
        case "nulvey_list_broadcasts": {
          const sp = new URLSearchParams();
          if (rawArgs.limit !== void 0) sp.set("limit", String(Math.min(100, Math.max(1, Math.round(Number(rawArgs.limit) || 25)))));
          if (typeof rawArgs.cursor === "string" && rawArgs.cursor.trim()) sp.set("cursor", rawArgs.cursor.trim());
          const qs = sp.toString();
          return toolSuccess(await callNulveyApi("GET", `/v1/broadcasts${qs ? `?${qs}` : ""}`));
        }
        case "nulvey_create_broadcast": {
          const audienceId = String(rawArgs.audience_id || "").trim();
          const from = String(rawArgs.from || "").trim();
          const subject = String(rawArgs.subject || "").trim();
          if (!audienceId || !from || !subject || !rawArgs.html && !rawArgs.text) {
            return toolError("Required arguments: audience_id, from, subject, and html or text.");
          }
          const payload = { audience_id: audienceId, from, subject };
          if (typeof rawArgs.name === "string") payload.name = rawArgs.name.trim();
          if (typeof rawArgs.reply_to === "string") payload.reply_to = rawArgs.reply_to.trim();
          if (typeof rawArgs.html === "string") payload.html = rawArgs.html;
          if (typeof rawArgs.text === "string") payload.text = rawArgs.text;
          return toolSuccess(await callNulveyApi("POST", "/v1/broadcasts", payload));
        }
        case "nulvey_send_broadcast": {
          const broadcastId = validateSafeResourceId(rawArgs.broadcastId, "broadcastId");
          return toolSuccess(await callNulveyApi("POST", `/v1/broadcasts/${broadcastId}/send`, {}));
        }
        case "nulvey_delete_broadcast": {
          const broadcastId = validateSafeResourceId(rawArgs.broadcastId, "broadcastId");
          return toolSuccess(await callNulveyApi("DELETE", `/v1/broadcasts/${broadcastId}`));
        }
        default:
          return toolError(`Unknown tool "${name}".`);
      }
    } catch (err) {
      return toolError(err?.message || "Nulvey MCP tool call failed.");
    }
  }
  async function readResource(uri) {
    switch (uri) {
      case "nulvey://workspace/domains":
        return {
          contents: [{ uri, mimeType: "application/json", text: redactApiTokens(JSON.stringify(await callNulveyApi("GET", "/v1/domains"), null, 2)) }]
        };
      case "nulvey://workspace/metrics":
        return {
          contents: [{ uri, mimeType: "application/json", text: redactApiTokens(JSON.stringify(await callNulveyApi("GET", "/v1/emails/metrics?days=15"), null, 2)) }]
        };
      case "nulvey://workspace/logs":
        return {
          contents: [{ uri, mimeType: "application/json", text: redactApiTokens(JSON.stringify(await callNulveyApi("GET", "/v1/logs?limit=25"), null, 2)) }]
        };
      case "nulvey://workspace/webhooks":
        return {
          contents: [{ uri, mimeType: "application/json", text: redactApiTokens(JSON.stringify(await callNulveyApi("GET", "/v1/webhooks"), null, 2)) }]
        };
      case "nulvey://workspace/suppressions":
        return {
          contents: [{ uri, mimeType: "application/json", text: redactApiTokens(JSON.stringify(await callNulveyApi("GET", "/v1/suppressions"), null, 2)) }]
        };
      case "nulvey://workspace/audiences":
        return {
          contents: [{ uri, mimeType: "application/json", text: redactApiTokens(JSON.stringify(await callNulveyApi("GET", "/v1/audiences"), null, 2)) }]
        };
      case "nulvey://workspace/broadcasts":
        return {
          contents: [{ uri, mimeType: "application/json", text: redactApiTokens(JSON.stringify(await callNulveyApi("GET", "/v1/broadcasts"), null, 2)) }]
        };
      case "nulvey://workspace/templates":
        return {
          contents: [{ uri, mimeType: "application/json", text: redactApiTokens(JSON.stringify(await callNulveyApi("GET", "/v1/templates"), null, 2)) }]
        };
      case "nulvey://docs/setup":
        return {
          contents: [{ uri, mimeType: "text/markdown", text: NULVEY_SETUP_RESOURCE_MD }]
        };
      default:
        throw Object.assign(new Error(`Resource not found: ${uri}`), { code: -32002 });
    }
  }
  function getPrompt(name, args2 = {}) {
    switch (name) {
      case "setup-domain-and-send": {
        const domain = String(args2.domain || "mail.yourdomain.com").trim();
        const sender = String(args2.sender || `auth@${domain}`).trim();
        return {
          description: "Register and verify a domain, lint HTML, and run a dry-run send.",
          messages: [
            {
              role: "user",
              content: {
                type: "text",
                text: `Set up Nulvey sending for domain "${domain}" with sender "${sender}".
1. Call nulvey_list_domains; if "${domain}" is absent, call nulvey_add_domain.
2. Output the exact DKIM, Return-Path MX, SPF, and recommended DMARC DNS records to publish.
3. Once published, call nulvey_verify_domain and nulvey_get_domain_recommendations.
4. Run nulvey_analyze_deliverability on the draft HTML before calling nulvey_send_email with dry_run: true and an idempotency_key.`
              }
            }
          ]
        };
      }
      case "audit-deliverability": {
        const domain = typeof args2.domain === "string" && args2.domain.trim() ? ` for "${args2.domain.trim()}"` : "";
        const days = Math.min(90, Math.max(1, Math.round(Number(args2.days) || 15)));
        return {
          description: "Deliverability and reputation audit using live workspace telemetry.",
          messages: [
            {
              role: "user",
              content: {
                type: "text",
                text: `Run a Nulvey deliverability audit${domain} over the last ${days} days.
1. Call nulvey_get_metrics (days: ${days}${domain ? `, domain: "${args2.domain.trim()}"` : ""}).
2. Call nulvey_list_domains and nulvey_get_domain_recommendations for each verified domain.
3. Call nulvey_list_logs (status: "4xx", limit: 25) and nulvey_list_suppressions.
4. Summarize concrete risks and exact DNS or payload fixes.`
              }
            }
          ]
        };
      }
      case "send-secret-email": {
        const from = String(args2.from || "auth@mail.yourdomain.com").trim();
        const to = String(args2.to || "user@example.com").trim();
        const subject = String(args2.subject || "Your one-time link").trim();
        return {
          description: "Send a transactional email with a client-keyed <secret> burn link.",
          messages: [
            {
              role: "user",
              content: {
                type: "text",
                text: `Prepare a Nulvey email from "${from}" to "${to}" with subject "${subject}".
Wrap sensitive values strictly inside <secret>...</secret> tags, run nulvey_analyze_deliverability first, then call nulvey_send_email with dry_run: true and a unique idempotency_key. Never log or repeat raw secrets in prose.`
              }
            }
          ]
        };
      }
      case "launch-broadcast": {
        const audienceId = String(args2.audienceId || "").trim();
        const from = String(args2.from || "updates@mail.yourdomain.com").trim();
        const subject = String(args2.subject || "Product update").trim();
        return {
          description: "Audit audience hygiene, draft a broadcast, and verify deliverability before sending.",
          messages: [
            {
              role: "user",
              content: {
                type: "text",
                text: `Prepare a broadcast for audience "${audienceId}" from "${from}" with subject "${subject}".
1. Call nulvey_list_contacts and nulvey_list_suppressions.
2. Run nulvey_analyze_deliverability on the HTML draft.
3. Create a draft with nulvey_create_broadcast.
4. Ask for explicit confirmation before calling nulvey_send_broadcast.`
              }
            }
          ]
        };
      }
      case "debug-webhook-delivery": {
        const webhookId = String(args2.webhookId || "").trim();
        return {
          description: "Inspect webhook delivery failures and replay safely.",
          messages: [
            {
              role: "user",
              content: {
                type: "text",
                text: `Debug Nulvey webhook "${webhookId}".
1. Call nulvey_list_webhook_deliveries (webhookId: "${webhookId}").
2. Inspect status codes, timeouts, or signature mismatches.
3. Optionally trigger nulvey_test_webhook or replay failed events via nulvey_replay_webhook_delivery.`
              }
            }
          ]
        };
      }
      case "rotate-domain-dns": {
        const domainId = String(args2.domainId || "").trim();
        return {
          description: "Inspect DNS alignment, force-refresh resolver cache, and verify domain.",
          messages: [
            {
              role: "user",
              content: {
                type: "text",
                text: `Audit DNS for Nulvey domain "${domainId}".
1. Call nulvey_get_domain and nulvey_get_domain_recommendations.
2. Run nulvey_force_refresh_dns.
3. Confirm DKIM, SPF, and DMARC status and list any exact DNS record fixes.`
              }
            }
          ]
        };
      }
      default:
        throw Object.assign(new Error(`Unknown prompt: ${name}`), { code: -32602 });
    }
  }
  async function handleJsonRpcMessage(req, headerProtocolVersion) {
    if (!isPlainJsonRpcObject(req) || typeof req.method !== "string") {
      return {
        jsonrpc: "2.0",
        id: isPlainJsonRpcObject(req) ? req.id ?? null : null,
        error: { code: -32600, message: "Invalid JSON-RPC request." }
      };
    }
    if (req.method === "notifications/initialized" || req.method === "notifications/cancelled" || req.id === void 0) {
      return null;
    }
    try {
      switch (req.method) {
        case "initialize":
          return {
            jsonrpc: "2.0",
            id: req.id,
            result: {
              protocolVersion: negotiateMcpProtocolVersion(
                req.params?.protocolVersion ?? headerProtocolVersion
              ),
              capabilities: {
                tools: { listChanged: false },
                resources: { subscribe: false, listChanged: false },
                prompts: { listChanged: false }
              },
              serverInfo: MCP_SERVER_INFO,
              instructions: "Use dry_run: true and nulvey_analyze_deliverability before live sends. Wrap sensitive values in <secret>...</secret> tags and pass idempotency_key on retries."
            }
          };
        case "ping":
          return { jsonrpc: "2.0", id: req.id, result: {} };
        case "tools/list":
          return {
            jsonrpc: "2.0",
            id: req.id,
            result: { tools: NULVEY_MCP_TOOLS }
          };
        case "tools/call": {
          const toolName = String(req.params?.name || "");
          if (!toolName) {
            return {
              jsonrpc: "2.0",
              id: req.id,
              error: { code: -32602, message: "Missing required param: name" }
            };
          }
          const toolArgs = req.params?.arguments && typeof req.params.arguments === "object" ? req.params.arguments : {};
          const result = await executeTool(toolName, toolArgs);
          return { jsonrpc: "2.0", id: req.id, result };
        }
        case "resources/list":
          return {
            jsonrpc: "2.0",
            id: req.id,
            result: { resources: NULVEY_MCP_RESOURCES }
          };
        case "resources/read": {
          const uri = String(req.params?.uri || "").trim();
          if (!uri) {
            return {
              jsonrpc: "2.0",
              id: req.id,
              error: { code: -32602, message: "Missing required param: uri" }
            };
          }
          return {
            jsonrpc: "2.0",
            id: req.id,
            result: await readResource(uri)
          };
        }
        case "prompts/list":
          return {
            jsonrpc: "2.0",
            id: req.id,
            result: { prompts: NULVEY_MCP_PROMPTS }
          };
        case "prompts/get": {
          const promptName = String(req.params?.name || "").trim();
          if (!promptName) {
            return {
              jsonrpc: "2.0",
              id: req.id,
              error: { code: -32602, message: "Missing required param: name" }
            };
          }
          const promptArgs = req.params?.arguments && typeof req.params.arguments === "object" ? req.params.arguments : {};
          return {
            jsonrpc: "2.0",
            id: req.id,
            result: getPrompt(promptName, promptArgs)
          };
        }
        default:
          return {
            jsonrpc: "2.0",
            id: req.id,
            error: { code: -32601, message: `Method not found: ${req.method}` }
          };
      }
    } catch (err) {
      const code = typeof err?.code === "number" ? err.code : -32603;
      return {
        jsonrpc: "2.0",
        id: req.id,
        error: { code, message: redactApiTokens(err?.message || "Internal MCP error") }
      };
    }
  }
  async function handleJsonRpcPayload(payload, headerProtocolVersion) {
    if (Array.isArray(payload)) {
      if (payload.length === 0) {
        return {
          status: 400,
          body: { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Empty JSON-RPC batch." } }
        };
      }
      if (payload.length > MAX_MCP_BATCH_SIZE) {
        return {
          status: 400,
          body: {
            jsonrpc: "2.0",
            id: null,
            error: {
              code: -32600,
              message: `Batch exceeds maximum size of ${MAX_MCP_BATCH_SIZE} requests.`
            }
          }
        };
      }
      const responses = [];
      for (const item of payload) {
        const res2 = await handleJsonRpcMessage(item, headerProtocolVersion);
        if (res2) responses.push(res2);
      }
      if (responses.length === 0) {
        return { status: 202, body: null };
      }
      return { status: 200, body: responses };
    }
    const res = await handleJsonRpcMessage(payload, headerProtocolVersion);
    if (!res) return { status: 202, body: null };
    return { status: 200, body: res };
  }
  return {
    handleJsonRpcMessage,
    handleJsonRpcPayload,
    executeTool,
    readResource,
    getPrompt,
    tools: NULVEY_MCP_TOOLS,
    resources: NULVEY_MCP_RESOURCES,
    prompts: NULVEY_MCP_PROMPTS,
    baseUrl
  };
}

// packages/mcp/src/cli.ts
var MAX_STDIO_LINE_BYTES = 10 * 1024 * 1024;
function writeJsonRpc(payload) {
  if (!process.stdout.writableEnded) {
    process.stdout.write(`${JSON.stringify(payload)}
`);
  }
}
var args = process.argv.slice(2);
if (args.includes("--version") || args.includes("-v")) {
  process.stdout.write(`${MCP_SERVER_INFO.version}
`);
  process.exit(0);
}
if (args.includes("--help") || args.includes("-h")) {
  process.stdout.write(
    `nulvey-mcp ${MCP_SERVER_INFO.version}
Stdio Model Context Protocol (MCP) server for Nulvey.

Environment variables:
  NULVEY_API_KEY       Scoped API key (nv_live_... or nv_test_...)
  NULVEY_API_BASE_URL  Optional HTTPS origin (default: https://nulvey-api.nexatools.in)

Commands:
  npx -y @nulvey/mcp   Start stdio MCP server
  --list-tools         Print all exposed tools, resources, and prompts offline
  --check              Verify base URL, API key presence, and live API reachability
  --version, -v        Print version
  --help, -h           Show this help text
`
  );
  process.exit(0);
}
if (args.includes("--list-tools")) {
  process.stdout.write(
    JSON.stringify(
      {
        server: MCP_SERVER_INFO,
        counts: {
          tools: NULVEY_MCP_TOOLS.length,
          resources: NULVEY_MCP_RESOURCES.length,
          prompts: NULVEY_MCP_PROMPTS.length
        },
        tools: NULVEY_MCP_TOOLS.map((t) => ({
          name: t.name,
          readOnly: Boolean(t.annotations?.readOnlyHint),
          destructive: Boolean(t.annotations?.destructiveHint)
        })),
        resources: NULVEY_MCP_RESOURCES.map((r) => r.uri),
        prompts: NULVEY_MCP_PROMPTS.map((p) => p.name)
      },
      null,
      2
    ) + "\n"
  );
  process.exit(0);
}
var safeBaseUrl = "";
try {
  safeBaseUrl = resolveSafeNulveyApiBaseUrl(
    process.env.NULVEY_API_BASE_URL || process.env.ZEROSEND_API_BASE_URL
  );
} catch (err) {
  process.stderr.write(
    `[nulvey-mcp] ${err instanceof Error ? err.message : "Invalid API base URL."}
`
  );
  process.exit(1);
}
if (args.includes("--check")) {
  const key = (process.env.NULVEY_API_KEY || process.env.ZEROSEND_API_KEY || "").trim();
  if (!key) {
    process.stderr.write("[nulvey-mcp] FAIL: NULVEY_API_KEY is not set.\n");
    process.exit(1);
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 1e4);
  fetch(`${safeBaseUrl}/v1/domains`, {
    method: "GET",
    headers: {
      Accept: "application/json",
      Authorization: `Bearer ${key}`
    },
    redirect: "manual",
    signal: controller.signal
  }).then(async (res) => {
    if (res.status >= 300 && res.status < 400) {
      process.stderr.write(`[nulvey-mcp] FAIL: Unexpected redirect HTTP ${res.status} from ${safeBaseUrl}.
`);
      process.exit(1);
    }
    if (!res.ok) {
      const body = await res.text().catch(() => "");
      process.stderr.write(
        `[nulvey-mcp] FAIL: ${safeBaseUrl}/v1/domains returned HTTP ${res.status}: ${redactApiTokens(body.slice(0, 200))}
`
      );
      process.exit(1);
    }
    const data = await res.json().catch(() => ({}));
    process.stdout.write(
      `OK: ${MCP_SERVER_INFO.name}@${MCP_SERVER_INFO.version} connected to ${safeBaseUrl} (${Array.isArray(data.data) ? data.data.length : 0} domain(s), ${NULVEY_MCP_TOOLS.length} tools ready).
`
    );
    process.exit(0);
  }).catch((err) => {
    process.stderr.write(
      `[nulvey-mcp] FAIL: ${redactApiTokens(err instanceof Error ? err.message : "Network error")}
`
    );
    process.exit(1);
  }).finally(() => clearTimeout(timer));
} else {
  if (!process.env.NULVEY_API_KEY && !process.env.ZEROSEND_API_KEY) {
    process.stderr.write(
      "[nulvey-mcp] Warning: NULVEY_API_KEY is not set. Tool calls will return an error until configured.\n"
    );
  }
  process.stdout.on("error", (err) => {
    if (err.code === "EPIPE") process.exit(0);
  });
  const server = createNulveyMcpServer();
  let queue = Promise.resolve();
  let buffered = Buffer.alloc(0);
  let discardingOversized = false;
  const enqueueLine = (lineBuf) => {
    const trimmed = lineBuf.toString("utf8").trim();
    if (!trimmed) return;
    queue = queue.then(async () => {
      let parsed;
      try {
        parsed = JSON.parse(trimmed);
      } catch {
        writeJsonRpc({
          jsonrpc: "2.0",
          id: null,
          error: { code: -32700, message: "Parse error" }
        });
        return;
      }
      const { body } = await server.handleJsonRpcPayload(parsed);
      if (body) {
        writeJsonRpc(body);
      }
    }).catch(() => {
      writeJsonRpc({
        jsonrpc: "2.0",
        id: null,
        error: { code: -32603, message: "Internal MCP transport error" }
      });
    });
  };
  const enqueueOversizedError = () => {
    queue = queue.then(() => {
      writeJsonRpc({
        jsonrpc: "2.0",
        id: null,
        error: { code: -32600, message: "JSON-RPC message exceeds maximum allowed size." }
      });
    });
  };
  process.stdin.on("data", (chunk) => {
    let data = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, "utf8");
    while (data.length > 0) {
      const nlIdx = data.indexOf(10);
      if (discardingOversized) {
        if (nlIdx === -1) return;
        discardingOversized = false;
        data = data.subarray(nlIdx + 1);
        continue;
      }
      if (nlIdx === -1) {
        if (buffered.length + data.length > MAX_STDIO_LINE_BYTES) {
          buffered = Buffer.alloc(0);
          discardingOversized = true;
          enqueueOversizedError();
          return;
        }
        buffered = buffered.length === 0 ? data : Buffer.concat([buffered, data]);
        return;
      }
      const framePart = data.subarray(0, nlIdx);
      if (buffered.length + framePart.length > MAX_STDIO_LINE_BYTES) {
        buffered = Buffer.alloc(0);
        enqueueOversizedError();
      } else {
        const frame = buffered.length === 0 ? framePart : Buffer.concat([buffered, framePart]);
        buffered = Buffer.alloc(0);
        enqueueLine(frame);
      }
      data = data.subarray(nlIdx + 1);
    }
  });
  process.stdin.on("end", () => {
    if (!discardingOversized && buffered.length > 0) {
      const tail = buffered;
      buffered = Buffer.alloc(0);
      enqueueLine(tail);
    }
  });
  const shutdown = () => {
    process.stdin.pause();
    void queue.finally(() => process.exit(0));
  };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}
