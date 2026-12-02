// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

// Production agent execution on the pi harness, with git checkpoints and audit logging.
// The checkpoint itself is created by the caller (AgentExecutionService) before and after
// runPiPrompt runs; this module owns the session, its audit/error logging, and the trace it
// produces, not the git commit around it.

import os from 'node:os';
import type { AgentMessage } from '@earendil-works/pi-agent-core';
import {
  type AgentSession,
  type AgentSessionEvent,
  createAgentSession,
  DefaultResourceLoader,
  getAgentDir,
  type ResourceLoader,
  SessionManager,
  SettingsManager,
  type Skill,
  type ToolDefinition,
} from '@earendil-works/pi-coding-agent';
import { fs, path } from 'zx';
import type { AuditSession } from '../../audit/index.js';
import { isLoggableAgentName, type SafeErrorDetails, safeErrorFromUnknown } from '../../audit/safe-fields.js';
import { BASH_TIMEOUT_EXTENSION_DIR, deliverablesDir } from '../../paths.js';
import { isRetryableFailure, PentestError } from '../../services/error-handling.js';
import { loadSecurityCandidatesConfig } from '../../services/java-security/cache.js';
import { AGENT_VALIDATORS } from '../../session-manager.js';
import type { ActivityLogger } from '../../types/activity-logger.js';
import { isBrowserAgent } from '../../utils/browser-agents.js';
import { formatTimestamp } from '../../utils/formatting.js';
import { Timer } from '../../utils/metrics.js';
import { createAuditLogger } from '../audit-logger.js';
import { resolveModelSelection } from '../models.js';
import {
  detectExecutionContext,
  formatAssistantOutput,
  formatCompletionMessage,
  formatErrorOutput,
  formatToolCall,
} from '../output-formatters.js';
import { createProgressManager } from '../progress-manager.js';
import type { CapturedSubmitTool } from '../submit-tool.js';
import { permissionSystemConfigExists, permissionSystemPackageDir } from './permission-system.js';
import { PI_RETRY_SETTINGS } from './retry-settings.js';
import {
  createSecurityCandidatesPrefetch,
  createSecurityCandidatesTool,
  isSecurityCandidatesAgent,
  type SecurityCandidatesToolOptions,
} from './security-candidates-tool.js';
import { createGlobTool, createTodoWriteTool } from './session-tools.js';
import { createTaskTool } from './task-tool.js';
import { TraceEmitter } from './trace-emitter.js';
import {
  providerTurnError,
  type SafeExecutionFailureDetails,
  type SafeProviderTurnDetails,
  safeExecutionFailureDetails,
  safeProviderTurnDetails,
} from './turn-error.js';

declare global {
  var SHANNON_DISABLE_LOADER: boolean | undefined;
}

/** Built-in pi tools enabled for every agent (custom tool names are appended). */
const BUILTIN_TOOLS = ['read', 'bash', 'edit', 'write', 'grep', 'find', 'ls'];

/** Build the playwright-cli Skill object injected for browser-using agents. */
function buildPlaywrightSkill(): Skill {
  const filePath =
    process.env.PLAYWRIGHT_CLI_SKILL_PATH ?? path.join(os.homedir(), '.claude/skills/playwright-cli/SKILL.md');
  const baseDir = path.dirname(filePath);
  return {
    name: 'playwright-cli',
    description:
      'Drive a real browser via the playwright-cli binary. Use for any task that navigates, clicks, ' +
      'fills forms, takes screenshots, or reads live pages.',
    filePath,
    baseDir,
    sourceInfo: { path: filePath, source: 'custom', scope: 'user', origin: 'top-level', baseDir },
    disableModelInvocation: false,
  };
}

async function buildResourceLoader(
  cwd: string,
  logger: ActivityLogger,
  agentName: string | null,
): Promise<ResourceLoader> {
  // Always enforce bounded bash timeouts so an unbounded command cannot hang the agent.
  const additionalExtensionPaths: string[] = [BASH_TIMEOUT_EXTENSION_DIR];
  if (permissionSystemConfigExists(getAgentDir())) {
    try {
      additionalExtensionPaths.push(permissionSystemPackageDir());
    } catch {
      logger.warn(
        'code_path deny config present but @gotgenes/pi-permission-system not resolvable — skipping enforcement',
      );
    }
  }

  // Only browser-driving agents get the playwright-cli skill; the rest run with no skills.
  const loader = new DefaultResourceLoader({
    cwd,
    agentDir: getAgentDir(),
    ...(additionalExtensionPaths.length > 0 && { additionalExtensionPaths }),
    ...(isBrowserAgent(agentName)
      ? {
          skillsOverride: (base) => ({
            skills: [buildPlaywrightSkill()],
            diagnostics: base.diagnostics,
          }),
        }
      : { noSkills: true }),
  });
  await loader.reload();
  return loader;
}

interface ChildUsage {
  cost: number;
  inputTokens: number;
  outputTokens: number;
  cacheReadTokens: number;
  cacheWriteTokens: number;
}

/**
 * Usage for one agent: the parent session plus every `task` sub-session it
 * spawned. Sub-sessions keep their own stats, so their spend is accumulated
 * separately and added here.
 */
function totalUsage(session: AgentSession | undefined, childUsage: ChildUsage) {
  const stats = session?.getSessionStats();
  return {
    cost: (stats?.cost ?? 0) + childUsage.cost,
    inputTokens: (stats?.tokens.input ?? 0) + childUsage.inputTokens,
    outputTokens: (stats?.tokens.output ?? 0) + childUsage.outputTokens,
    cacheReadTokens: (stats?.tokens.cacheRead ?? 0) + childUsage.cacheReadTokens,
    cacheWriteTokens: (stats?.tokens.cacheWrite ?? 0) + childUsage.cacheWriteTokens,
  };
}

export interface PiPromptResult {
  result?: string | null | undefined;
  success: boolean;
  duration: number;
  turns?: number | undefined;
  cost: number;
  inputTokens?: number | undefined;
  outputTokens?: number | undefined;
  cacheReadTokens?: number | undefined;
  cacheWriteTokens?: number | undefined;
  model?: string | undefined;
  error?: string | undefined;
  errorType?: string | undefined;
  retryable?: boolean | undefined;
  structuredOutput?: unknown;
}

function outputLines(lines: string[]): void {
  for (const line of lines) {
    console.log(line);
  }
}

async function writeErrorLog(
  sourceDir: string,
  error: SafeErrorDetails,
  duration: number,
  turns: number,
  retryable: boolean,
  providerDetails?: SafeProviderTurnDetails,
  executionDetails?: SafeExecutionFailureDetails,
): Promise<void> {
  try {
    const errorLog = {
      timestamp: formatTimestamp(),
      agent: 'pi-executor',
      error: { code: error.code, category: error.category, message: error.message },
      duration,
      turns,
      retryable,
      ...(providerDetails !== undefined && { provider: providerDetails }),
      ...(executionDetails !== undefined && { execution: executionDetails }),
    };
    const logPath = path.join(deliverablesDir(sourceDir), 'error.log');
    await fs.appendFile(logPath, `${JSON.stringify(errorLog)}\n`);
  } catch {
    // Best-effort error log writing - don't propagate failures
  }
}

export async function validateAgentOutput(
  result: PiPromptResult,
  agentName: string | null,
  sourceDir: string,
  logger: ActivityLogger,
  queueFilenameOverride?: string,
): Promise<boolean> {
  logger.info(`Validating ${agentName} agent output`);
  try {
    if (!result.success || (!result.result && result.structuredOutput === undefined)) {
      logger.error('Validation failed: Agent execution was unsuccessful');
      return false;
    }
    // Not every agent has a deliverable-structure validator registered. Absence is not treated as
    // a failure: the agent already reported success above, so an agent with no validator passes on
    // that alone rather than being held to a check that was never defined for it.
    const validator = agentName ? AGENT_VALIDATORS[agentName as keyof typeof AGENT_VALIDATORS] : undefined;
    if (!validator) {
      logger.warn(`No validator found for agent "${agentName}" - assuming success`);
      return true;
    }
    logger.info(`Using validator for agent: ${agentName}`, { sourceDir });
    const validationResult = await validator(sourceDir, logger, queueFilenameOverride);
    if (validationResult) {
      logger.info('Validation passed: Required files/structure present');
    } else {
      logger.error('Validation failed: Missing required deliverable files');
    }
    return validationResult;
  } catch (error) {
    const errMsg = error instanceof Error ? error.message : String(error);
    logger.error(`Validation failed with error: ${errMsg}`);
    return false;
  }
}

/** Concatenate the text blocks of an assistant message (skips thinking + tool calls). */
function extractAssistantText(message: AgentMessage): string {
  if (message.role !== 'assistant') return '';
  const blocks = message.content as Array<{ type: string; text?: string }>;
  return blocks
    .filter((c) => c.type === 'text')
    .map((c) => c.text ?? '')
    .join('\n');
}

// Low-level pi execution. Drives one agent session to completion with progress and
// audit logging. Exported for Temporal activities to call single-attempt execution.
export async function runPiPrompt(
  prompt: string,
  sourceDir: string,
  context: string = '',
  description: string = 'Agent analysis',
  agentName: string | null = null,
  auditSession: AuditSession | null = null,
  logger: ActivityLogger,
  callerTools?: ToolDefinition[],
  deliverablesSubdir?: string,
  cancellationSignal?: AbortSignal,
  submitTool?: CapturedSubmitTool,
  attemptNumber: number = 1,
): Promise<PiPromptResult> {
  // 1. Initialize timing and prompt. A submit tool appends its directive so the
  //    instruction to call it lives with the tool, not in every prompt file.
  const timer = new Timer(`agent-${description.toLowerCase().replace(/\s+/g, '-')}`);
  const basePrompt = context ? `${context}\n\n${prompt}` : prompt;
  // Inject at execution time: live-mounted prompt files of an existing worker
  // are deliberately left untouched. Applies only to newly built workers.
  const evidenceDirective =
    agentName?.endsWith('-exploit') && callerTools?.some((tool) => tool.name === 'capture_http_request')
      ? '\n\nEvidence and manual reproduction: YOU (the exploit agent) must choose verification_method (http/browser/mixed/other), http_evidence_display (include/omit), and a specific http_evidence_reason in add_exploit. When including HTTP, select only the actual proving exchanges in http_evidence_ids. When omitting HTTP, leave those IDs empty and preserve original browser/other observations in proof_of_impact, optionally browser_evidence_files. Use shannon-curl or capture_http_request for the validation itself; both register receipts in this collector. They send and record the SAME invocation. Do not repeat state-changing or browser proofs merely to obtain HTTP evidence. reproduction_capture_ids independently selects actual captured commands in execution order, including setup/cleanup; it defaults to displayed HTTP IDs and can be empty for manual/browser proof. The host records argv and file dependencies; commands do NOT need verify_http_replay to enter reproduce.sh. Exported browser reproduction stays manual. XSS must also provide browser_replay with the documented UI steps and a payload containing the literal XSS_MARKER placeholder from its schema; Record executes this in a fresh host browser and checks that exact random challenge, observed either as a dialog or through an explicit assert_text DOM step. A pure client-side sink (URL fragment or DOM write) whose payload never reaches the server may set http_replay to null with http_replay_unavailable_reason; Record then verifies it with the browser receipt alone. In the Exploit stage, verify_http_replay is optional, sends real requests, and must never be used solely to satisfy capture/script publication. list_http_evidence lists existing IDs without network requests.\n'
      : '';
  const fullPrompt = (submitTool?.directive ? basePrompt + submitTool.directive : basePrompt) + evidenceDirective;

  // 2. Set up progress and audit infrastructure
  const execContext = detectExecutionContext(description);
  const progress = createProgressManager(
    { description, useCleanOutput: execContext.useCleanOutput },
    global.SHANNON_DISABLE_LOADER ?? false,
  );
  const auditLogger = createAuditLogger(auditSession, agentName, attemptNumber);

  logger.info(`Running pi agent: ${description}...`);

  // 3. Expose bash-invoked CLI tooling (playwright-cli, save-deliverable) to the
  //    environment pi's bash tool inherits. These are constant per container, so
  //    setting them on process.env is parallel-safe across this workflow's agents.
  process.env.PLAYWRIGHT_MCP_OUTPUT_DIR = deliverablesSubdir
    ? path.join(sourceDir, path.dirname(deliverablesSubdir), '.playwright-cli')
    : path.join(sourceDir, '.shannon', '.playwright-cli');
  if (deliverablesSubdir) process.env.SHANNON_DELIVERABLES_SUBDIR = deliverablesSubdir;
  process.env.SHANNON_DELIVERABLES_DIR = path.join(
    sourceDir,
    ...(deliverablesSubdir ? deliverablesSubdir.split('/') : ['.shannon', 'deliverables']),
  );

  // 4. Resolve model + auth, then assemble the tool set (universal task/todo tools
  //    plus any caller-supplied collector/submit tools).
  const selection = await resolveModelSelection();
  const resourceLoader = await buildResourceLoader(sourceDir, logger, agentName);
  const agentNameCandidate = agentName ?? '';
  const parentAgentName = isLoggableAgentName(agentNameCandidate) ? agentNameCandidate : 'pre-recon';
  // The durable trace log is path-addressed, so parent, child, and Capella writers all
  // reach the same file without sharing a stream handle.
  const workflowLogPath = auditSession?.workflowLogPath;
  const traceEmitter = workflowLogPath
    ? new TraceEmitter(workflowLogPath, { kind: 'agent', agent: parentAgentName })
    : undefined;
  // Accumulates usage from in-process `task` child sessions so the parent's reported
  // cost includes sub-agent spend (their getSessionStats is separate from ours).
  const childUsage: ChildUsage = { cost: 0, inputTokens: 0, outputTokens: 0, cacheReadTokens: 0, cacheWriteTokens: 0 };
  // The Java candidate retriever is registered only for the Pre-Recon/Recon stages, and only while
  // the feature is enabled. The check uses the actual agent name, not the log-safe fallback, so the
  // tool is never exposed to the vulnerability-analysis or exploitation agents.
  const securityCandidatesEnabled = isSecurityCandidatesAgent(agentName) && loadSecurityCandidatesConfig().enabled;
  const securityCandidatesOptions: SecurityCandidatesToolOptions = {
    context: {
      ...(auditSession !== null && { run_id: auditSession.sessionMetadata.id }),
      stage: parentAgentName,
    },
    log: (event) => logger.info('security_candidates_call', { ...event }),
  };
  const securityCandidateTools: ToolDefinition[] = securityCandidatesEnabled
    ? [createSecurityCandidatesTool(sourceDir, securityCandidatesOptions)]
    : [];
  // Sub-agents get one automatic candidate prefetch before their first turn, so they start with the
  // source/sink leads instead of spending a turn on the optional tool. Only Pre-Recon/Recon have the
  // tool, so only their children are prefetched.
  const securityCandidatePrefetch = securityCandidatesEnabled
    ? createSecurityCandidatesPrefetch(sourceDir, securityCandidatesOptions)
    : undefined;
  let pendingError: PentestError | null = null;
  // Parent failures remain terminal; child failures can be resolved by an explicit successful retry.
  let pendingProviderDetails: SafeProviderTurnDetails | null = null;
  const childFailures = new Map<PentestError, SafeProviderTurnDetails | undefined>();
  const customTools: ToolDefinition[] = [
    createTaskTool({
      httpEvidenceTools: callerTools?.filter((tool) =>
        ['capture_http_request', 'list_http_evidence', 'verify_http_replay'].includes(tool.name),
      ),
      ...(securityCandidateTools.length > 0 && { securityCandidateTools }),
      ...(securityCandidatePrefetch !== undefined && { securityCandidatePrefetch }),
      model: selection.model,
      modelRuntime: selection.modelRuntime,
      cwd: sourceDir,
      parentAgentName,
      onFailure: (error, details) => {
        childFailures.set(error, details);
      },
      onRecovery: (error) => childFailures.delete(error),
      ...(workflowLogPath !== undefined && { workflowLogPath }),
      ...(traceEmitter !== undefined && {
        onDelegationStart: (child: string) => traceEmitter.delegationStart(child),
      }),
      onUsage: (usage) => {
        childUsage.cost += usage.cost;
        childUsage.inputTokens += usage.inputTokens;
        childUsage.outputTokens += usage.outputTokens;
        childUsage.cacheReadTokens += usage.cacheReadTokens;
        childUsage.cacheWriteTokens += usage.cacheWriteTokens;
      },
      createResourceLoader: () => buildResourceLoader(sourceDir, logger, agentName),
      ...(cancellationSignal && { cancellationSignal }),
    }),
    createTodoWriteTool(),
    createGlobTool(sourceDir),
    ...securityCandidateTools,
    ...(callerTools ?? []),
    ...(submitTool ? [submitTool.tool] : []),
  ];
  // pi's `tools` allowlist gates custom tools too — list every custom name.
  const tools = [...BUILTIN_TOOLS, ...customTools.map((t) => t.name)];

  let turnCount = 0;
  // Declared out here so the catch can bill spend accrued before a failure.
  let session: AgentSession | undefined;

  // Abort the in-flight agent when the Temporal activity is cancelled (UI/CLI cancel).
  // Without this the top-level session runs to startToCloseTimeout despite the cancel.
  const onCancellation = (): void => {
    void session?.abort().catch(() => {
      // Best-effort — the session is torn down regardless once the prompt unwinds.
    });
  };

  progress.start();

  try {
    ({ session } = await createAgentSession({
      cwd: sourceDir,
      model: selection.model,
      tools,
      customTools,
      modelRuntime: selection.modelRuntime,
      sessionManager: SessionManager.inMemory(),
      // Temporal owns agent restarts, pi absorbs transport faults (see
      // PI_RETRY_SETTINGS); compaction stays on to guard against context overflow
      // on long agent runs.
      settingsManager: SettingsManager.inMemory({ retry: PI_RETRY_SETTINGS, compaction: { enabled: true } }),
      resourceLoader,
    }));

    // Wire activity cancellation to the session now that it exists.
    if (cancellationSignal?.aborted) {
      onCancellation();
    } else {
      cancellationSignal?.addEventListener('abort', onCancellation, { once: true });
    }

    // 5. Map pi events to audit logging + progress + error capture.
    session.subscribe((event: AgentSessionEvent) => {
      switch (event.type) {
        case 'turn_end': {
          turnCount += 1;
          const msg = event.message;
          const text = extractAssistantText(msg);
          if (text.trim()) {
            progress.stop();
            outputLines(formatAssistantOutput(text, execContext, turnCount, description));
            progress.start();
          }
          if (msg.role === 'assistant' && msg.stopReason === 'error') {
            pendingError = pendingError ?? providerTurnError(msg, 'Agent error', selection.model.contextWindow);
            pendingProviderDetails =
              pendingProviderDetails ?? safeProviderTurnDetails(msg, selection.model.contextWindow);
          }
          break;
        }
        case 'tool_execution_start': {
          const count = submitTool?.tool.name === event.toolName ? submitTool.safeCount : undefined;
          traceEmitter?.toolStart(event.toolCallId, event.toolName, event.args, count);
          const toolLines = formatToolCall(
            event.toolName,
            event.args as Record<string, unknown>,
            execContext,
            description,
          );
          if (toolLines.length > 0) {
            progress.stop();
            outputLines(toolLines);
            progress.start();
          }
          break;
        }
        case 'tool_execution_end': {
          traceEmitter?.toolEnd(event.toolCallId, event.isError);
          break;
        }
        case 'compaction_end':
          if (!event.aborted && !event.willRetry && event.errorMessage) {
            pendingError =
              pendingError ??
              new PentestError(`Context compaction failed: ${event.errorMessage.slice(0, 200)}`, 'unknown', true);
          }
          break;
        default:
          break;
      }
    });

    // 6. Run the agent to completion (resolves at agent_end).
    await session.prompt(fullPrompt);

    // 7. Surface any error captured during the run.
    if (pendingError) throw pendingError;
    const unresolvedChild = childFailures.entries().next().value;
    if (unresolvedChild !== undefined) {
      pendingProviderDetails = unresolvedChild[1] ?? null;
      throw unresolvedChild[0];
    }

    // 8. Read usage/cost and final text.
    const usage = totalUsage(session, childUsage);
    const result = session.getLastAssistantText() ?? null;

    const duration = timer.stop();
    progress.finish(formatCompletionMessage(execContext, description, turnCount, duration));

    // Capture the submit tool's structured payload so callers read it off the
    // result instead of holding a reference to the tool.
    const structuredOutput = submitTool?.getCaptured();
    await auditLogger.flush();
    await traceEmitter?.flush();

    return {
      result,
      success: true,
      duration,
      turns: turnCount,
      cost: usage.cost,
      inputTokens: usage.inputTokens,
      outputTokens: usage.outputTokens,
      cacheReadTokens: usage.cacheReadTokens,
      cacheWriteTokens: usage.cacheWriteTokens,
      model: selection.model.id,
      ...(structuredOutput !== undefined && { structuredOutput }),
    };
  } catch (error) {
    // 9. Handle errors: log, write error file, return failure
    const duration = timer.stop();
    const err = error as Error & { code?: string; status?: number };
    const safeError = safeErrorFromUnknown(err);
    const retryable = isRetryableFailure(err);
    await auditLogger.logError(safeError, duration, turnCount);
    await auditLogger.flush();
    await traceEmitter?.flush();
    progress.stop();
    outputLines(formatErrorOutput(safeError, execContext, duration, turnCount, retryable));
    if (pendingProviderDetails) {
      console.log(`  provider-turn: ${JSON.stringify(pendingProviderDetails)}`);
    }
    const executionDetails = safeExecutionFailureDetails(err);
    console.log(`  execution-error: ${JSON.stringify(executionDetails)}`);
    await writeErrorLog(
      sourceDir,
      safeError,
      duration,
      turnCount,
      retryable,
      pendingProviderDetails ?? undefined,
      executionDetails,
    );

    // A failed agent still spent money — on its own turns and, since Shannon's
    // prompts delegate the heavy work, mostly on `task` sub-agents. Both count
    // toward the run's usage.
    const usage = totalUsage(session, childUsage);

    return {
      error: safeError.message,
      errorType: safeError.code,
      success: false,
      duration,
      turns: turnCount,
      cost: usage.cost,
      inputTokens: usage.inputTokens,
      outputTokens: usage.outputTokens,
      cacheReadTokens: usage.cacheReadTokens,
      cacheWriteTokens: usage.cacheWriteTokens,
      retryable,
    };
  } finally {
    session?.dispose();
    cancellationSignal?.removeEventListener('abort', onCancellation);
  }
}
