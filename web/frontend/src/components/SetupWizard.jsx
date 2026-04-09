/**
 * SetupWizard.jsx - Backward compatibility re-export
 *
 * This file re-exports the refactored SetupWizard component from the
 * SetupWizard directory to maintain compatibility with existing imports.
 *
 * The component has been refactored into phase-specific sub-components:
 * - SetupWizard/SetupWizard.jsx: Main orchestrator component
 * - SetupWizard/HardwarePhase.jsx: Hardware detection UI
 * - SetupWizard/OUIPhase.jsx: Vendor database download
 * - SetupWizard/EnvironmentPhase.jsx: Deployment context selection
 * - SetupWizard/ChannelsPhase.jsx: Channel activity display
 * - SetupWizard/PCAPUploadPhase.jsx: PCAP file upload interface
 * - SetupWizard/ScanIntroPhase.jsx: Scan duration configuration
 * - SetupWizard/ScanningPhase.jsx: Live scanning progress
 * - SetupWizard/ReviewPhase.jsx: AP group review and selection
 * - SetupWizard/DonePhase.jsx: Completion screen with mission save
 * - SetupWizard/ErrorBoundary.jsx: Error handling per phase
 */

export { SetupWizard } from './SetupWizard/index.jsx'
export {
  HardwarePhase,
  OUIPhase,
  EnvironmentPhase,
  ChannelsPhase,
  PCAPUploadPhase,
  ScanIntroPhase,
  ScanningPhase,
  ReviewPhase,
  DonePhase,
  ErrorBoundary,
} from './SetupWizard/index.jsx'
