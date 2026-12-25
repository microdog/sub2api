<template>
  <AppLayout>
    <div class="space-y-6">
      <section
        class="flex flex-col gap-4 border-b border-gray-200 pb-5 dark:border-dark-700 sm:flex-row sm:items-end sm:justify-between"
      >
        <div class="min-w-0">
          <h2 class="text-lg font-semibold text-gray-900 dark:text-white">
            {{ t("admin.plugins.title") }}
          </h2>
          <p class="mt-1 max-w-3xl text-sm text-gray-500 dark:text-gray-400">
            {{ t("admin.plugins.description") }}
          </p>
          <div
            class="mt-3 flex flex-wrap gap-2 text-xs text-gray-600 dark:text-gray-300"
          >
            <span class="rounded bg-gray-100 px-2 py-1 dark:bg-dark-700">{{
              t("admin.plugins.onlyOpenAI")
            }}</span>
            <span class="rounded bg-gray-100 px-2 py-1 dark:bg-dark-700">{{
              t("admin.plugins.contentScope")
            }}</span>
          </div>
        </div>

        <div class="flex flex-shrink-0 items-center gap-2">
          <input
            ref="fileInput"
            class="hidden"
            type="file"
            accept=".s2plugin,application/zip"
            @change="handleFileSelected"
          />
          <button
            type="button"
            class="btn btn-primary"
            :disabled="uploading"
            @click="fileInput?.click()"
          >
            <Icon name="upload" size="sm" />
            {{ uploading ? t("common.processing") : t("admin.plugins.upload") }}
          </button>
          <button
            type="button"
            class="btn btn-secondary"
            :disabled="loading"
            :title="t('common.refresh')"
            @click="loadPlugins"
          >
            <Icon name="refresh" size="sm" />
            <span class="sr-only">{{ t("common.refresh") }}</span>
          </button>
        </div>
      </section>

      <p class="text-xs text-gray-500 dark:text-gray-400">
        {{ t("admin.plugins.uploadHint") }}
      </p>

      <div
        class="border border-blue-200 bg-blue-50 px-4 py-3 text-sm text-blue-800 dark:border-blue-900/60 dark:bg-blue-950/30 dark:text-blue-200"
      >
        <p>{{ t("admin.plugins.runtimeNotice") }}</p>
        <p class="mt-1">{{ t("admin.plugins.menuNotice") }}</p>
      </div>

      <div
        v-if="loading"
        class="flex min-h-48 items-center justify-center text-sm text-gray-500"
      >
        {{ t("common.loading") }}
      </div>

      <div
        v-else-if="plugins.length === 0"
        class="flex min-h-56 flex-col items-center justify-center border border-dashed border-gray-300 px-6 text-center dark:border-dark-600"
      >
        <Icon name="cube" size="xl" class="text-gray-400" />
        <p class="mt-3 font-medium text-gray-800 dark:text-gray-200">
          {{ t("admin.plugins.empty") }}
        </p>
        <p class="mt-1 max-w-lg text-sm text-gray-500 dark:text-gray-400">
          {{ t("admin.plugins.emptyHint") }}
        </p>
      </div>

      <div v-else class="grid grid-cols-1 gap-4 xl:grid-cols-2">
        <article
          v-for="plugin in plugins"
          :key="plugin.id"
          class="card overflow-hidden border border-gray-200 dark:border-dark-700"
        >
          <div
            class="flex flex-wrap items-start justify-between gap-3 border-b border-gray-100 p-5 dark:border-dark-700"
          >
            <div class="min-w-0">
              <div class="flex flex-wrap items-center gap-2">
                <h3
                  class="truncate text-base font-semibold text-gray-900 dark:text-white"
                >
                  {{ plugin.name }}
                </h3>
                <span class="font-mono text-xs text-gray-500"
                  >v{{ plugin.version }}</span
                >
                <span
                  class="rounded px-2 py-0.5 text-xs font-medium"
                  :class="stateClass(plugin.state)"
                >
                  {{ t(`admin.plugins.${plugin.state}`) }}
                </span>
              </div>
              <p class="mt-1 text-xs text-gray-500">
                {{ plugin.plugin_key
                }}<span v-if="plugin.author"> · {{ plugin.author }}</span>
              </p>
              <p
                v-if="plugin.description"
                class="mt-2 text-sm text-gray-600 dark:text-gray-300"
              >
                {{ plugin.description }}
              </p>
            </div>
            <div class="flex flex-wrap gap-2">
              <button
                v-if="isContentPlugin(plugin)"
                type="button"
                class="btn btn-secondary btn-sm"
                aria-haspopup="dialog"
                @click="openPluginGroups(plugin)"
              >
                {{ t("admin.plugins.groups") }}
              </button>
              <button
                type="button"
                class="btn btn-secondary btn-sm"
                @click="openConfiguration(plugin)"
              >
                <Icon name="cog" size="sm" />
                {{ t("admin.plugins.configure") }}
              </button>
            </div>
          </div>

          <div class="grid grid-cols-1 gap-x-6 gap-y-4 p-5 md:grid-cols-2">
            <div>
              <p class="text-xs font-medium uppercase text-gray-500">
                {{ t("admin.plugins.compatibility") }}
              </p>
              <div class="mt-2 flex items-center gap-2">
                <span
                  class="rounded px-2 py-0.5 text-xs font-medium"
                  :class="compatibilityClass(plugin.compatibility.status)"
                >
                  {{ t(`admin.plugins.${plugin.compatibility.status}`) }}
                </span>
                <span class="text-xs text-gray-500 dark:text-gray-400">{{
                  plugin.compatibility.message
                }}</span>
              </div>
              <dl
                class="mt-3 grid grid-cols-[auto,1fr] gap-x-3 gap-y-1 text-xs"
              >
                <dt class="text-gray-500">
                  {{ t("admin.plugins.currentVersion") }}
                </dt>
                <dd class="font-mono text-gray-800 dark:text-gray-200">
                  {{ plugin.compatibility.current_sub2api_version }}
                </dd>
                <dt class="text-gray-500">
                  {{ t("admin.plugins.requiredVersion") }}
                </dt>
                <dd class="font-mono text-gray-800 dark:text-gray-200">
                  {{ plugin.compatibility.required_sub2api_version }}
                </dd>
                <dt class="text-gray-500">
                  {{ t("admin.plugins.recommendedVersion") }}
                </dt>
                <dd class="font-mono text-gray-800 dark:text-gray-200">
                  {{ plugin.compatibility.recommended_sub2api_version || "-" }}
                </dd>
              </dl>
            </div>

            <div>
              <p class="text-xs font-medium uppercase text-gray-500">
                {{ t("admin.plugins.runtime") }}
              </p>
              <div class="mt-2 flex flex-wrap gap-2 text-xs">
                <span
                  class="rounded px-2 py-0.5"
                  :class="
                    plugin.runtime_healthy
                      ? 'bg-emerald-100 text-emerald-700 dark:bg-emerald-900/30 dark:text-emerald-300'
                      : 'bg-gray-100 text-gray-600 dark:bg-dark-700 dark:text-gray-300'
                  "
                >
                  {{
                    plugin.runtime_healthy
                      ? t("admin.plugins.healthy")
                      : t("admin.plugins.unhealthy")
                  }}
                </span>
                <span
                  class="rounded bg-gray-100 px-2 py-0.5 text-gray-600 dark:bg-dark-700 dark:text-gray-300"
                >
                  {{ t("admin.plugins.signature") }}:
                  {{ t(`admin.plugins.${plugin.signature_status}`) }}
                </span>
              </div>
              <div
                v-if="pluginStatuses[plugin.id]"
                class="mt-2 flex flex-wrap items-center gap-2 text-xs"
              >
                <span
                  class="rounded px-2 py-0.5"
                  :class="
                    pluginStatuses[plugin.id]?.healthy
                      ? 'bg-emerald-100 text-emerald-700 dark:bg-emerald-900/30 dark:text-emerald-300'
                      : 'bg-red-100 text-red-700 dark:bg-red-900/30 dark:text-red-300'
                  "
                >
                  {{
                    pluginStatuses[plugin.id]?.healthy
                      ? t("admin.plugins.pluginReady")
                      : t("admin.plugins.pluginUnavailable")
                  }}
                </span>
                <span
                  v-if="pluginStatuses[plugin.id]?.message"
                  class="break-words"
                  :class="
                    pluginStatuses[plugin.id]?.healthy
                      ? 'text-gray-500 dark:text-gray-400'
                      : 'text-red-600 dark:text-red-400'
                  "
                >
                  {{ pluginStatuses[plugin.id]?.message }}
                </span>
              </div>
              <p
                v-if="plugin.last_error"
                class="mt-3 break-words text-xs text-red-600 dark:text-red-400"
              >
                {{ plugin.last_error }}
              </p>
              <p
                v-else-if="plugin.runtime_message"
                class="mt-3 break-words text-xs text-gray-500"
              >
                {{ plugin.runtime_message }}
              </p>
            </div>

            <div class="md:col-span-2">
              <label
                class="flex items-center justify-between gap-4 text-xs font-medium text-gray-600 dark:text-gray-300"
              >
                <span>{{
                  isContentPlugin(plugin)
                    ? t("admin.plugins.contentRollout")
                    : t("admin.plugins.rollout")
                }}</span>
                <span class="w-11 text-right font-mono"
                  >{{
                    rolloutValues[plugin.id] ?? currentRollout(plugin)
                  }}%</span
                >
              </label>
              <input
                :value="rolloutValues[plugin.id] ?? currentRollout(plugin)"
                type="range"
                min="1"
                max="100"
                step="1"
                class="mt-2 w-full accent-primary-600"
                :disabled="hasEnabledBinding(plugin) || isContentPlugin(plugin)"
                @input="setRollout(plugin.id, $event)"
              />
            </div>
          </div>

          <div
            class="flex flex-wrap justify-end gap-2 border-t border-gray-100 px-5 py-4 dark:border-dark-700"
          >
            <button
              type="button"
              class="btn btn-secondary btn-sm"
              :disabled="busyID === plugin.id"
              @click="testPlugin(plugin)"
            >
              <Icon name="beaker" size="sm" />
              {{ t("admin.plugins.test") }}
            </button>
            <button
              v-if="hasEnabledBinding(plugin)"
              type="button"
              class="btn btn-secondary btn-sm"
              :disabled="busyID === plugin.id"
              @click="disablePlugin(plugin)"
            >
              <Icon name="ban" size="sm" />
              {{ t("admin.plugins.disable") }}
            </button>
            <button
              v-else
              type="button"
              class="btn btn-primary btn-sm"
              :disabled="
                busyID === plugin.id ||
                plugin.state === 'starting' ||
                !plugin.compatibility.compatible
              "
              @click="enablePlugin(plugin)"
            >
              <Icon name="play" size="sm" />
              {{ t("admin.plugins.enable") }}
            </button>
            <button
              type="button"
              class="btn btn-danger btn-sm"
              :disabled="busyID === plugin.id || hasEnabledBinding(plugin)"
              @click="uninstallPlugin(plugin)"
            >
              <Icon name="trash" size="sm" />
              {{ t("admin.plugins.uninstall") }}
            </button>
          </div>
        </article>
      </div>

      <BaseDialog
        :show="configPlugin !== null"
        :title="
          t('admin.plugins.configTitle', { name: configPlugin?.name || '' })
        "
        width="full"
        @close="closeConfiguration"
      >
        <div
          class="relative min-h-[520px] overflow-hidden bg-gray-50 dark:bg-dark-900"
          :style="{ height: `${iframeHeight}px` }"
        >
          <div
            v-if="uiLoading"
            class="absolute inset-0 z-10 flex items-center justify-center text-sm text-gray-500"
          >
            {{ t("admin.plugins.loadingUI") }}
          </div>
          <div
            v-if="uiError"
            class="absolute inset-0 z-20 flex flex-col items-center justify-center p-8 text-center"
          >
            <Icon name="exclamationTriangle" size="xl" class="text-amber-500" />
            <p class="mt-3 font-medium text-gray-800 dark:text-gray-200">
              {{ t("admin.plugins.uiUnavailable") }}
            </p>
            <p class="mt-1 max-w-xl text-sm text-gray-500">{{ uiError }}</p>
          </div>
          <iframe
            v-if="uiSession"
            ref="pluginFrame"
            :src="uiSession.url"
            sandbox="allow-scripts"
            referrerpolicy="no-referrer"
            class="h-full w-full border-0 bg-white dark:bg-dark-900"
            :title="
              t('admin.plugins.configTitle', { name: configPlugin?.name || '' })
            "
            @load="handlePluginFrameLoad"
          />
        </div>
      </BaseDialog>

      <BaseDialog
        :show="groupPlugin !== null"
        :title="t('admin.plugins.groupScope.title', { name: groupPlugin?.name || '' })"
        :close-on-escape="groupToDisable === null && !groupUpdate?.stepUp.visible.value"
        :show-close-button="false"
        @close="closePluginGroups"
      >
        <div class="space-y-4">
          <p class="text-sm text-gray-600 dark:text-gray-300">
            {{ t("admin.plugins.groupScope.description") }}
          </p>
          <p
            v-if="groupPlugin && !hasEnabledBinding(groupPlugin)"
            class="rounded-md bg-amber-50 px-3 py-2 text-sm text-amber-800 dark:bg-amber-900/20 dark:text-amber-300"
          >
            {{ t("admin.plugins.groupScope.masterOff") }}
          </p>
          <div>
            <label for="plugin-group-search" class="mb-1 block text-sm font-medium">
              {{ t("admin.plugins.groupScope.search") }}
            </label>
            <input
              id="plugin-group-search"
              ref="groupSearchInput"
              v-model="groupSearch"
              type="search"
              class="input w-full"
              @keydown.shift.tab.exact.prevent="groupCloseButton?.focus()"
            />
          </div>
          <div v-if="groupLoadFailed" class="flex flex-wrap items-center justify-between gap-2">
            <p role="alert" class="text-sm text-red-600 dark:text-red-400">
              {{ t("admin.plugins.groupScope.loadFailed") }}
            </p>
            <button type="button" class="btn btn-secondary btn-sm" @click="loadPluginGroups">
              {{ t("admin.plugins.groupScope.retry") }}
            </button>
          </div>
          <p v-else-if="groupList === null" role="status" class="text-sm text-gray-500 dark:text-gray-400">
            {{ t("common.loading") }}
          </p>
          <p v-else-if="filteredGroups.length === 0" role="status" class="text-sm text-gray-500 dark:text-gray-400">
            {{ groupList.length === 0 ? t("admin.plugins.groupScope.empty") : t("admin.plugins.groupScope.noMatches") }}
          </p>
          <ul v-else class="max-h-80 divide-y divide-gray-200 overflow-y-auto rounded-md border border-gray-200 dark:divide-dark-600 dark:border-dark-600">
            <li v-for="group in filteredGroups" :key="group.id" class="flex items-center justify-between gap-3 p-3">
              <div class="min-w-0">
                <p class="break-words text-sm font-medium text-gray-900 dark:text-white">
                  {{ group.name }}
                </p>
                <p
                  :id="`plugin-group-details-${group.id}`"
                  class="mt-1 flex flex-wrap items-center gap-2 text-xs text-gray-500 dark:text-gray-400"
                >
                  <span>#{{ group.id }}</span>
                  <span>{{ groupPlatformLabel(group.platform) }}</span>
                  <span v-if="group.status !== 'active'" class="rounded bg-gray-100 px-1.5 py-0.5 dark:bg-dark-700">
                    {{ t("admin.plugins.groupScope.inactive") }}
                  </span>
                </p>
              </div>
              <div class="flex shrink-0 items-center gap-2">
                <span aria-hidden="true" class="text-xs text-gray-600 dark:text-gray-300">
                  {{ group.enabled ? t("admin.plugins.groupScope.on") : t("admin.plugins.groupScope.off") }}
                </span>
                <Toggle
                  :model-value="group.enabled"
                  :aria-label="t('admin.plugins.groupScope.toggleLabel', { name: group.name, id: group.id })"
                  :aria-describedby="`plugin-group-details-${group.id}`"
                  :aria-disabled="groupUpdate !== null || groupToDisable !== null"
                  @update:model-value="changeGroupEnabled(group, $event)"
                />
              </div>
            </li>
          </ul>
        </div>
        <template #footer>
          <div class="flex items-center justify-end gap-3">
            <p v-if="groupUpdate && groupList !== null" role="status" class="text-sm text-gray-500 dark:text-gray-400">
              {{ t("common.processing") }}
            </p>
            <button
              ref="groupCloseButton"
              type="button"
              class="btn btn-secondary"
              @click="closePluginGroups"
              @keydown.tab.exact.prevent="groupSearchInput?.focus()"
            >
              {{ t("common.close") }}
            </button>
          </div>
        </template>
      </BaseDialog>
      <ConfirmDialog
        v-if="groupPlugin"
        :show="groupToDisable !== null"
        :title="t('admin.plugins.groupScope.confirmTitle', { name: groupToDisable?.name || '', id: groupToDisable?.id || '' })"
        :message="t('admin.plugins.groupScope.confirmMessage')"
        :confirm-text="t('admin.plugins.groupScope.confirmOff')"
        danger
        @confirm="confirmDisableGroup"
        @cancel="groupToDisable = null"
      />
      <ConfirmDialog
        v-if="previewConsent"
        :show="true"
        :title="t('admin.plugins.previewExternalTitle')"
        :message="t('admin.plugins.previewExternalMessage')"
        :confirm-text="t('admin.plugins.previewExternalConfirm')"
        @confirm="previewConsent.confirm"
        @cancel="previewConsent.cancel"
      />
      <TotpStepUpDialog :controller="pluginStepUp" />
      <TotpStepUpDialog v-if="groupUpdate" :key="groupUpdate.id" :controller="groupUpdate.stepUp" />
    </div>
  </AppLayout>
</template>

<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, shallowRef, watch } from "vue";
import { useI18n } from "vue-i18n";
import {
  adminAPI,
  type PluginInstallation,
  type PluginUISession,
} from "@/api/admin";
import type { ContentPluginGroup, PluginStatusResult } from "@/api/admin/plugins";
import { useAppStore } from "@/stores";
import { platformLabel } from "@/utils/platformColors";
import AppLayout from "@/components/layout/AppLayout.vue";
import BaseDialog from "@/components/common/BaseDialog.vue";
import ConfirmDialog from "@/components/common/ConfirmDialog.vue";
import Toggle from "@/components/common/Toggle.vue";
import Icon from "@/components/icons/Icon.vue";
import TotpStepUpDialog from "@/components/auth/TotpStepUpDialog.vue";
import {
  isStepUpBlocked,
  isStepUpCancelled,
  isStepUpRequired,
  StepUpCancelledError,
  stepUpBlockReason,
  useStepUp,
  type StepUpController,
} from "@/composables/useStepUp";

interface PluginBridgeMessage {
  source?: string;
  bridge_token?: string;
  type?: string;
  request_id?: string;
  config?: unknown;
  text?: unknown;
  height?: unknown;
  level?: unknown;
  message?: unknown;
}

const { t, locale } = useI18n();
const appStore = useAppStore();
const pluginStepUp = useStepUp();
const plugins = ref<PluginInstallation[]>([]);
const pluginStatuses = ref<Record<number, PluginStatusResult>>({});
let pluginStatusGeneration = 0;
const loading = ref(false);
const uploading = ref(false);
const busyID = ref<number | null>(null);
const fileInput = ref<HTMLInputElement | null>(null);
const rolloutValues = ref<Record<number, number>>({});
const groupPlugin = shallowRef<PluginInstallation | null>(null);
const groupList = ref<ContentPluginGroup[] | null>(null);
const groupSearch = ref("");
const groupSearchInput = ref<HTMLInputElement | null>(null);
const groupCloseButton = ref<HTMLButtonElement | null>(null);
const groupLoadFailed = ref(false);
const groupUpdate = shallowRef<{ id: number; stepUp: StepUpController } | null>(null);
let nextGroupUpdateId = 0;
const groupToDisable = shallowRef<ContentPluginGroup | null>(null);
const pendingGroupWrites = new Map<number, Promise<unknown>>();
let groupDialogVersion = 0;

const filteredGroups = computed(() => {
  const groups = groupList.value ?? [];
  const query = groupSearch.value.trim().toLowerCase();
  if (!query) return groups;
  return groups.filter((group) =>
    group.name.toLowerCase().includes(query) ||
    `#${group.id}`.includes(query) ||
    group.platform.toLowerCase().includes(query) ||
    groupPlatformLabel(group.platform).toLowerCase().includes(query),
  );
});

const configPlugin = ref<PluginInstallation | null>(null);
const uiSession = ref<PluginUISession | null>(null);
const pluginFrame = ref<HTMLIFrameElement | null>(null);
const uiLoading = ref(false);
const uiError = ref("");
const iframeHeight = ref(640);
const pluginFrameLoaded = ref(false);
interface PendingBridgeRequest {
  isActive: () => boolean;
  finish: (payload?: Record<string, unknown>) => void;
}

interface PreviewConsent {
  request: PendingBridgeRequest;
  confirm: () => void;
  cancel: () => void;
}

const previewTextLimit = 16 * 1024;
const previewConfigLimit = 256 * 1024;
const utf8 = new TextEncoder();
const pendingBridgeRequests = new Map<string, PendingBridgeRequest>();
const previewConsent = shallowRef<PreviewConsent | null>(null);
let uiSessionVersion = 0;
let localePort: MessagePort | undefined;
const bridgeLocale = computed(() => locale.value === "zh" ? "zh" : "en");

watch(bridgeLocale, (locale) => {
  const session = uiSession.value;
  if (!localePort || !session || !pluginFrame.value?.isConnected) return;
  localePort.postMessage({
    source: "sub2api-plugin-host",
    bridge_token: session.bridge_token,
    type: "ui.locale",
    locale,
  });
});

function errorMessage(error: unknown): string {
  if (typeof error === "object" && error !== null && "message" in error) {
    return String(
      (error as { message?: unknown }).message || t("common.unknownError"),
    );
  }
  return t("common.unknownError");
}

function reportSensitiveActionError(error: unknown): void {
  if (isStepUpCancelled(error)) return;
  if (isStepUpBlocked(error)) {
    appStore.showError(
      stepUpBlockReason(error) === "STEP_UP_ADMIN_API_KEY_FORBIDDEN"
        ? t("stepUp.adminApiKeyForbidden")
        : t("stepUp.notEnabled"),
    );
    return;
  }
  appStore.showError(errorMessage(error));
}

function refreshPluginStatus(plugin: PluginInstallation, generation: number): void {
  if (plugin.state !== "enabled") return;
  void adminAPI.plugins
    .status(plugin.id)
    .then((status) => {
      if (generation !== pluginStatusGeneration) return;
      pluginStatuses.value[plugin.id] = status;
    })
    .catch(() => {});
}

async function loadPlugins(): Promise<void> {
  const generation = ++pluginStatusGeneration;
  pluginStatuses.value = {};
  loading.value = true;
  try {
    const list = await adminAPI.plugins.list();
    if (generation !== pluginStatusGeneration) return;
    plugins.value = list;
    for (const plugin of list) {
      rolloutValues.value[plugin.id] = currentRollout(plugin);
      refreshPluginStatus(plugin, generation);
    }
  } catch (error: unknown) {
    if (generation === pluginStatusGeneration) appStore.showError(errorMessage(error));
  } finally {
    if (generation === pluginStatusGeneration) loading.value = false;
  }
}

async function handleFileSelected(event: Event): Promise<void> {
  const target = event.target as HTMLInputElement;
  const file = target.files?.[0];
  target.value = "";
  if (!file || !file.name.toLowerCase().endsWith(".s2plugin")) {
    appStore.showError(t("admin.plugins.fileRequired"));
    return;
  }
  uploading.value = true;
  try {
    await pluginStepUp.run(() => adminAPI.plugins.upload(file));
    appStore.showSuccess(t("admin.plugins.uploadSuccess"));
    await loadPlugins();
  } catch (error: unknown) {
    reportSensitiveActionError(error);
  } finally {
    uploading.value = false;
  }
}

function currentRollout(plugin: PluginInstallation): number {
  if (isContentPlugin(plugin)) return 100;
  return plugin.bindings[0]?.rollout_percent || 100;
}

function isContentPlugin(plugin: PluginInstallation): boolean {
  return plugin.bindings.some(
    (binding) => binding.capability === "gateway.content_processor.v1",
  );
}

function hasEnabledBinding(plugin: PluginInstallation): boolean {
  return plugin.bindings.some((binding) => binding.enabled);
}

function setRollout(id: number, event: Event): void {
  const value = Number((event.target as HTMLInputElement).value);
  rolloutValues.value[id] = Math.min(100, Math.max(1, value));
}

async function enablePlugin(plugin: PluginInstallation): Promise<void> {
  let acceptUntested = false;
  if (!plugin.compatibility.tested) {
    acceptUntested = window.confirm(t("admin.plugins.confirmUntested"));
    if (!acceptUntested) return;
  }
  busyID.value = plugin.id;
  try {
    await pluginStepUp.run(() =>
      adminAPI.plugins.enable(
        plugin.id,
        isContentPlugin(plugin) ? 100 : rolloutValues.value[plugin.id] || 100,
        acceptUntested,
      ),
    );
    appStore.showSuccess(t("admin.plugins.enableSuccess"));
    await loadPlugins();
  } catch (error: unknown) {
    reportSensitiveActionError(error);
  } finally {
    busyID.value = null;
  }
}

async function disablePlugin(plugin: PluginInstallation): Promise<void> {
  if (!window.confirm(t("admin.plugins.confirmDisable"))) return;
  busyID.value = plugin.id;
  try {
    await pluginStepUp.run(() => adminAPI.plugins.disable(plugin.id));
    appStore.showSuccess(t("admin.plugins.disableSuccess"));
    await loadPlugins();
  } catch (error: unknown) {
    reportSensitiveActionError(error);
  } finally {
    busyID.value = null;
  }
}

async function uninstallPlugin(plugin: PluginInstallation): Promise<void> {
  if (!window.confirm(t("admin.plugins.confirmUninstall"))) return;
  busyID.value = plugin.id;
  try {
    await pluginStepUp.run(() => adminAPI.plugins.remove(plugin.id));
    appStore.showSuccess(t("admin.plugins.uninstallSuccess"));
    await loadPlugins();
  } catch (error: unknown) {
    reportSensitiveActionError(error);
  } finally {
    busyID.value = null;
  }
}

async function testPlugin(plugin: PluginInstallation): Promise<void> {
  busyID.value = plugin.id;
  try {
    const result = await pluginStepUp.run(() =>
      adminAPI.plugins.test(plugin.id),
    );
    if (result.success)
      appStore.showSuccess(result.message || t("admin.plugins.testSuccess"));
    else appStore.showError(result.message || t("common.error"));
  } catch (error: unknown) {
    reportSensitiveActionError(error);
  } finally {
    busyID.value = null;
  }
}

function groupPlatformLabel(platform: string): string {
  return t(`admin.groups.platforms.${platform}`, platformLabel(platform));
}

function openPluginGroups(plugin: PluginInstallation): void {
  closePluginGroups();
  groupPlugin.value = plugin;
  void loadPluginGroups();
}

function closePluginGroups(): void {
  groupDialogVersion++;
  groupPlugin.value = null;
  groupList.value = null;
  groupSearch.value = "";
  groupLoadFailed.value = false;
  groupUpdate.value?.stepUp.onCancel();
  groupUpdate.value = null;
  groupToDisable.value = null;
}

async function loadPluginGroups(): Promise<void> {
  const plugin = groupPlugin.value;
  if (!plugin) return;
  const version = groupDialogVersion;
  if (groupList.value !== null || groupLoadFailed.value) groupSearchInput.value?.focus();
  groupList.value = null;
  groupLoadFailed.value = false;
  // Reopening the same plugin must read after any PUT that already went out.
  const pendingWrite = pendingGroupWrites.get(plugin.id);
  if (pendingWrite) await pendingWrite.catch(() => {});
  if (version !== groupDialogVersion) return;
  try {
    const groups = await adminAPI.plugins.listGroups(plugin.id);
    if (version === groupDialogVersion) groupList.value = groups;
  } catch {
    if (version === groupDialogVersion) groupLoadFailed.value = true;
  }
}

function changeGroupEnabled(group: ContentPluginGroup, enabled: boolean): void {
  if (groupUpdate.value || groupToDisable.value || !groupList.value?.includes(group)) return;
  if (enabled) void saveGroupEnabled(group, true);
  else groupToDisable.value = group;
}

function confirmDisableGroup(): void {
  const group = groupToDisable.value;
  groupToDisable.value = null;
  if (group) void saveGroupEnabled(group, false);
}

function handleGroupStepUpEscape(event: KeyboardEvent): void {
  const stepUp = groupUpdate.value?.stepUp;
  if (event.key !== "Escape" || !stepUp?.visible.value) return;
  event.preventDefault();
  event.stopPropagation();
  stepUp.onCancel();
}

function groupWriteNeedsReadback(error: unknown): boolean {
  if (isStepUpBlocked(error) || isStepUpRequired(error)) return false;
  const status = typeof error === "object" && error !== null && "status" in error ? error.status : null;
  return typeof status !== "number" || status < 400 || status >= 500 ||
    status === 404 || status === 408 || status === 409;
}

async function saveGroupEnabled(group: ContentPluginGroup, enabled: boolean): Promise<void> {
  const plugin = groupPlugin.value;
  if (!plugin) return;
  const version = groupDialogVersion;
  const stepUp = useStepUp();
  // Keep any late verification callback attached to this update's controller.
  groupUpdate.value = { id: ++nextGroupUpdateId, stepUp };
  try {
    const result = await stepUp.run(async () => {
      if (version !== groupDialogVersion) throw new StepUpCancelledError();
      const write = adminAPI.plugins.setGroupEnabled(plugin.id, group.id, enabled);
      pendingGroupWrites.set(plugin.id, write);
      try {
        return await write;
      } catch (error: unknown) {
        // A challenge for a closed dialog must not open a TOTP prompt.
        if (version !== groupDialogVersion) throw new StepUpCancelledError();
        throw error;
      } finally {
        pendingGroupWrites.delete(plugin.id);
      }
    });
    if (version !== groupDialogVersion) return;
    if (result?.group_id === group.id && result.enabled === enabled) {
      group.enabled = result.enabled;
    } else {
      await loadPluginGroups();
    }
  } catch (error: unknown) {
    if (version !== groupDialogVersion) return;
    if (isStepUpCancelled(error)) {
      groupSearchInput.value?.focus();
      return;
    }
    reportSensitiveActionError(error);
    if (groupWriteNeedsReadback(error)) await loadPluginGroups();
  } finally {
    if (version === groupDialogVersion) groupUpdate.value = null;
  }
}

async function openConfiguration(plugin: PluginInstallation): Promise<void> {
  const version = ++uiSessionVersion;
  configPlugin.value = plugin;
  uiSession.value = null;
  pluginFrameLoaded.value = false;
  resetPluginBridge();
  uiLoading.value = true;
  uiError.value = "";
  iframeHeight.value = 640;
  try {
    const session = await adminAPI.plugins.createUISession(plugin.id);
    if (version !== uiSessionVersion) return;
    uiSession.value = session;
  } catch (error: unknown) {
    if (version !== uiSessionVersion) return;
    uiLoading.value = false;
    uiError.value = errorMessage(error);
  }
}

function closeConfiguration(): void {
  const plugin = configPlugin.value;
  uiSessionVersion++;
  resetPluginBridge();
  pluginFrameLoaded.value = false;
  configPlugin.value = null;
  uiSession.value = null;
  uiLoading.value = false;
  uiError.value = "";
  if (plugin) refreshPluginStatus(plugin, pluginStatusGeneration);
}

function resetPluginBridge(): void {
  for (const request of pendingBridgeRequests.values()) request.finish();
  localePort?.close();
  localePort = undefined;
}

function handlePluginFrameLoad(): void {
  if (pluginFrameLoaded.value) resetPluginBridge();
  pluginFrameLoaded.value = true;
  uiLoading.value = false;
}

function registerBridgeRequest(
  id: string,
  type: string,
  session: PluginUISession,
  frame: Window,
  channel?: { port: MessagePort; controller?: AbortController },
): PendingBridgeRequest {
  const timeoutMs = channel?.controller ? 110_000 : 30_000;
  const deadline = performance.now() + timeoutMs;
  const request: PendingBridgeRequest = {
    isActive: () =>
      pendingBridgeRequests.get(id) === request &&
      uiSession.value === session &&
      pluginFrame.value?.isConnected === true &&
      pluginFrame.value.contentWindow === frame &&
      performance.now() < deadline,
    finish(payload) {
      if (pendingBridgeRequests.get(id) !== request) return;
      const reply = payload && request.isActive()
        ? {
            source: "sub2api-plugin-host",
            bridge_token: session.bridge_token,
            type: `${type}.result`,
            request_id: id,
            ...payload,
            ...(type === "config.load" && { locale: bridgeLocale.value }),
          }
        : null;
      pendingBridgeRequests.delete(id);
      window.clearTimeout(timeout);
      if (previewConsent.value?.request === request) previewConsent.value.cancel();
      if (channel) {
        // The port belongs to the requesting document. A WindowProxy can refer
        // to a new document before the iframe load event fires.
        try {
          if (reply) {
            channel.port.postMessage(reply);
            if (type === "config.load") {
              localePort?.close();
              localePort = channel.port;
            }
          } else {
            channel.controller?.abort();
          }
        } finally {
          if (localePort !== channel.port) channel.port.close();
        }
      } else if (reply) {
        frame.postMessage(reply, "*");
      }
    },
  };
  const timeout = window.setTimeout(request.finish, timeoutMs);
  pendingBridgeRequests.set(id, request);
  return request;
}

function isConfigObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function isBoundedPreviewConfig(config: unknown): config is Record<string, unknown> {
  if (!isConfigObject(config)) return false;
  try {
    // Limit the traversal as well as the final JSON. Structured clone can share
    // references that expand into much larger trees when serialized to JSON.
    let units = 0;
    const json = JSON.stringify(config, function (this: unknown, key, value: unknown) {
      units += 1 + (Array.isArray(this) ? 0 : key.length);
      if (typeof value === "string") units += value.length;
      if (units > previewConfigLimit) throw new RangeError();
      return value;
    });
    return json.startsWith("{") && json.length <= previewConfigLimit &&
      utf8.encode(json).length <= previewConfigLimit;
  } catch {
    return false;
  }
}

function confirmExternalPreview(request: PendingBridgeRequest): Promise<boolean> {
  if (previewConsent.value) return Promise.resolve(false);
  return new Promise((resolve) => {
    const settle = (confirmed: boolean) => {
      if (previewConsent.value !== consent) return;
      previewConsent.value = null;
      resolve(confirmed);
    };
    const consent: PreviewConsent = {
      request,
      confirm: () => settle(true),
      cancel: () => settle(false),
    };
    previewConsent.value = consent;
  });
}

async function previewContent(
  plugin: PluginInstallation,
  message: PluginBridgeMessage,
  request: PendingBridgeRequest,
  signal: AbortSignal,
): Promise<void> {
  const id = plugin.id;
  const { config, text } = message;
  if (!isContentPlugin(plugin) || !pluginFrameLoaded.value) {
    request.finish({ ok: false, error: t("admin.plugins.bridgeRejected") });
    return;
  }
  if (
    typeof text !== "string" || !text || text.length > previewTextLimit ||
    utf8.encode(text).length > previewTextLimit || !isBoundedPreviewConfig(config)
  ) {
    request.finish({ ok: false, error: t("admin.plugins.previewInvalid") });
    return;
  }

  // The plugin's JSON decoder also accepts case-insensitive field names.
  const external = Object.keys(config).some((key) => {
    const inference = config[key];
    return key.toLowerCase() === "inference" && isConfigObject(inference) &&
      Object.keys(inference).some((field) => field.toLowerCase() === "mode" && inference[field] === "external");
  });
  const allowExternal = external && await confirmExternalPreview(request);
  if (external && !allowExternal) {
    request.finish({ ok: false, error: t("common.cancel") });
    return;
  }
  if (!request.isActive()) return;

  try {
    const result = await runConfigStepUp(request, () =>
      adminAPI.plugins.preview(id, { config, text, allow_external: allowExternal }, signal),
    );
    request.finish({
      ok: true,
      result: { text: result.text, blocked: result.blocked, hits: result.hits },
    });
  } catch (error: unknown) {
    request.finish({
      ok: false,
      error: isStepUpCancelled(error) ? t("common.cancel") : t("admin.plugins.previewFailed"),
    });
  }
}

function runConfigStepUp<T>(
  request: PendingBridgeRequest | undefined,
  action: () => Promise<T>,
): Promise<T> {
  return pluginStepUp.run(async () => {
    if (!request?.isActive()) throw new StepUpCancelledError();
    try {
      return await action();
    } catch (error: unknown) {
      // A late challenge must not open a TOTP prompt for a closed frame.
      if (!request.isActive()) throw new StepUpCancelledError();
      throw error;
    }
  });
}

async function handleBridgeMessage(event: MessageEvent): Promise<void> {
  const session = uiSession.value;
  const plugin = configPlugin.value;
  const iframe = pluginFrame.value;
  const frame = iframe?.contentWindow;
  if (!session?.bridge_token || !plugin || !iframe?.isConnected || !frame || event.source !== frame || event.origin !== "null")
    return;
  const message = event.data as PluginBridgeMessage;
  if (
    !message ||
    message.source !== "sub2api-plugin-ui" ||
    message.bridge_token !== session.bridge_token
  )
    return;

  const requestID = typeof message.request_id === "string" ? message.request_id.trim() : "";
  if (message.type === "content.preview") {
    const [port] = event.ports;
    if (!port || event.ports.length !== 1 || !requestID || pendingBridgeRequests.has(requestID)) {
      for (const port of event.ports) port.close();
      return;
    }
    const controller = new AbortController();
    const request = registerBridgeRequest(requestID, message.type, session, frame, { port, controller });
    await previewContent(plugin, message, request, controller.signal);
    return;
  }

  let request: PendingBridgeRequest | undefined;
  if (
    message.type === "config.load" || message.type === "config.save" ||
    message.type === "config.test" || message.type === "plugin.status"
  ) {
    const ports = message.type === "config.load" ? event.ports : [];
    if (!requestID || pendingBridgeRequests.has(requestID) || ports.length > 1) {
      for (const port of ports) port.close();
      return;
    }
    const [port] = ports;
    request = registerBridgeRequest(requestID, message.type, session, frame, port && { port });
  }

  try {
    switch (message.type) {
      case "sub2api.plugin.ready":
        uiLoading.value = false;
        break;
      case "config.load": {
        const config = await adminAPI.plugins.getConfig(plugin.id);
        request?.finish({ ok: true, config, ...(isContentPlugin(plugin) && { content_preview: true }) });
        break;
      }
      case "config.save": {
        if (
          !message.config ||
          typeof message.config !== "object" ||
          Array.isArray(message.config)
        ) {
          throw new Error(t("admin.plugins.bridgeRejected"));
        }
        const config = await runConfigStepUp(request, () =>
          adminAPI.plugins.saveConfig(
            plugin.id,
            message.config as Record<string, unknown>,
          ),
        );
        if (!request?.isActive()) return;
        request.finish({ ok: true, config });
        appStore.showSuccess(t("common.saved"));
        break;
      }
      case "config.test": {
        const result = await runConfigStepUp(request, () =>
          adminAPI.plugins.test(plugin.id),
        );
        if (!request?.isActive()) return;
        request.finish({ ok: result.success, result });
        // A successful result is delivered back to the plugin UI, which owns how it
        // presents it (inline status, or an explicit ui.notify). Only force a host
        // toast on failure so genuine errors are never silently dropped — plugins
        // may call config.test for lightweight status polling, not just as an
        // explicit "test" action, and those must not spam a success toast.
        if (!result.success)
          appStore.showError(result.message || t("common.error"));
        break;
      }
      case "plugin.status": {
        // Read-only runtime status (the plugin's Health snapshot). It has no side
        // effects, so it is intentionally NOT step-up gated and never raises a host
        // toast — the plugin UI renders it however it likes. This is the generic
        // channel for any plugin to surface live state without abusing config.test.
        const result = await adminAPI.plugins.status(plugin.id);
        request?.finish({ ok: true, result });
        break;
      }
      case "ui.resize": {
        const height = Number(message.height);
        if (Number.isFinite(height))
          iframeHeight.value = Math.min(960, Math.max(520, Math.round(height)));
        break;
      }
      case "ui.notify": {
        const text =
          typeof message.message === "string"
            ? message.message.slice(0, 500)
            : "";
        if (!text) break;
        if (message.level === "error") appStore.showError(text);
        else if (message.level === "success") appStore.showSuccess(text);
        else appStore.showInfo(text);
        break;
      }
    }
  } catch (error: unknown) {
    if (request && !request.isActive()) return;
    if (isStepUpBlocked(error)) reportSensitiveActionError(error);
    request?.finish({
      ok: false,
      error: isStepUpCancelled(error) ? t("common.cancel") : errorMessage(error),
    });
  }
}

function stateClass(state: PluginInstallation["state"]): string {
  if (state === "enabled")
    return "bg-emerald-100 text-emerald-700 dark:bg-emerald-900/30 dark:text-emerald-300";
  if (state === "error" || state === "incompatible")
    return "bg-red-100 text-red-700 dark:bg-red-900/30 dark:text-red-300";
  if (state === "starting")
    return "bg-amber-100 text-amber-700 dark:bg-amber-900/30 dark:text-amber-300";
  return "bg-gray-100 text-gray-600 dark:bg-dark-700 dark:text-gray-300";
}

function compatibilityClass(
  status: PluginInstallation["compatibility"]["status"],
): string {
  if (status === "compatible")
    return "bg-emerald-100 text-emerald-700 dark:bg-emerald-900/30 dark:text-emerald-300";
  if (status === "untested")
    return "bg-amber-100 text-amber-700 dark:bg-amber-900/30 dark:text-amber-300";
  return "bg-red-100 text-red-700 dark:bg-red-900/30 dark:text-red-300";
}

onMounted(() => {
  document.addEventListener("keydown", handleGroupStepUpEscape, true);
  window.addEventListener("message", handleBridgeMessage);
  void loadPlugins();
});

onBeforeUnmount(() => {
  document.removeEventListener("keydown", handleGroupStepUpEscape, true);
  window.removeEventListener("message", handleBridgeMessage);
  closePluginGroups();
  closeConfiguration();
});
</script>
