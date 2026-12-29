import { AromBaseClient } from '../core/client.js';
import { assertNonEmptyString, assertRange } from '../core/validators.js';
import type { RequestOptions } from '../types/index.js';

export interface RoiVec3 {
  r: number;
  g: number;
  b: number;
}

/** Mirrors `ROITheme` in `ROI_Terminal/include/ROI_Types.hpp`. */
export interface RoiTheme {
  background: RoiVec3;
  sidebar: RoiVec3;
  topbar: RoiVec3;
  pillBox: RoiVec3;
  textValid: RoiVec3;
  textUnknown: RoiVec3;
  textNormal: RoiVec3;
  ghostText: RoiVec3;
  scrollbar: RoiVec3;
}

export interface RoiAlertPattern {
  pattern: string;
  highlightColor: RoiVec3;
}

export interface RoiBspNode {
  isSplit: boolean;
  isVertical: boolean;
  ratio: number;
  tabIndex: number;
  left?: RoiBspNode | undefined;
  right?: RoiBspNode | undefined;
}

export interface RoiViewportState {
  activePrompt: string;
  activeInput: string;
  ghostSuggestion: string;
  scrollOffset: number;
  isPythonMode: boolean;
  isMonitoring: boolean;
  hasActiveAlert: boolean;
  lastExecutionTimeMs: number;
  bounds: { xMin: number; yMin: number; xMax: number; yMax: number };
  isFocused: boolean;
}

export interface RoiScreenSnapshot {
  viewports: RoiViewportState[];
  activeTabIndex: number;
  totalTabs: number;
  theme: RoiTheme;
  paletteOpen: boolean;
  paletteInput: string;
  paletteMatches: string[];
}

export function createDefaultRoiTheme(): RoiTheme {
  return {
    background: { r: 0.05, g: 0.07, b: 0.1 },
    sidebar: { r: 0.07, g: 0.09, b: 0.13 },
    topbar: { r: 0.08, g: 0.1, b: 0.15 },
    pillBox: { r: 0.12, g: 0.16, b: 0.24 },
    textValid: { r: 0.25, g: 0.85, b: 0.55 },
    textUnknown: { r: 0.95, g: 0.35, b: 0.35 },
    textNormal: { r: 0.9, g: 0.93, b: 0.97 },
    ghostText: { r: 0.45, g: 0.5, b: 0.58 },
    scrollbar: { r: 0.22, g: 0.28, b: 0.38 },
  };
}

export function createRoiBspSplit(
  leftTabIndex: number,
  rightTabIndex: number,
  isVertical = true,
  ratio = 0.5,
): RoiBspNode {
  assertRange(ratio, 0.1, 0.9, 'ratio');
  return {
    isSplit: true,
    isVertical,
    ratio,
    tabIndex: leftTabIndex,
    left: { isSplit: false, isVertical: true, ratio: 0.5, tabIndex: leftTabIndex },
    right: { isSplit: false, isVertical: true, ratio: 0.5, tabIndex: rightTabIndex },
  };
}

/**
 * Direct SDK client for **ROI Terminal**:
 * GPU-accelerated BSP-tiling terminal, RAMDisk VFS, command execution, live telemetry, alert patterns, and themes.
 */
export class AromRoiModule {
  constructor(private readonly client: AromBaseClient) {}

  public createDefaultTheme(): RoiTheme {
    return createDefaultRoiTheme();
  }

  public createBspSplit(leftTabIndex: number, rightTabIndex: number, isVertical = true, ratio = 0.5): RoiBspNode {
    return createRoiBspSplit(leftTabIndex, rightTabIndex, isVertical, ratio);
  }

  public async executeCommand(
    command: string,
    tabIndex = 0,
    options: RequestOptions = {},
  ): Promise<{ output: string; executionTimeMs: number; exitCode: number }> {
    assertNonEmptyString(command, 'command');
    return this.client.request('/v1/roi/exec', 'POST', { command, tabIndex }, true, options);
  }

  public getSnapshot(options: RequestOptions = {}): Promise<RoiScreenSnapshot> {
    return this.client.request('/v1/roi/snapshot', 'GET', undefined, true, options);
  }

  public setTheme(theme: RoiTheme, options: RequestOptions = {}): Promise<{ applied: boolean }> {
    return this.client.request('/v1/roi/theme', 'PUT', theme, true, options);
  }

  public setAlertPatterns(
    patterns: RoiAlertPattern[],
    options: RequestOptions = {},
  ): Promise<{ count: number }> {
    return this.client.request('/v1/roi/alerts', 'PUT', { patterns }, true, options);
  }

  public async pushTelemetrySample(
    tabIndex: number,
    value: number,
    options: RequestOptions = {},
  ): Promise<{ accepted: boolean }> {
    return this.client.request('/v1/roi/telemetry', 'POST', { tabIndex, value }, true, options);
  }

  public async readRamDisk(path: string, options: RequestOptions = {}): Promise<{ path: string; content: string }> {
    assertNonEmptyString(path, 'path');
    return this.client.request(`/v1/roi/vfs?path=${encodeURIComponent(path)}`, 'GET', undefined, true, options);
  }

  public async writeRamDisk(
    path: string,
    content: string,
    options: RequestOptions = {},
  ): Promise<{ written: boolean; bytes: number }> {
    assertNonEmptyString(path, 'path');
    return this.client.request('/v1/roi/vfs', 'PUT', { path, content }, true, options);
  }
}
