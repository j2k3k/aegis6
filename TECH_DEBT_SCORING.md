# Tech Debt Scoring Methodology & Quick Reference

## Scoring Formula

```
Priority = (Impact + Risk) × (6 - Effort)
```

Where:
- **Impact (1-5):** How much does this affect system health, performance, developer velocity?
  - 1 = Negligible (nice-to-have optimization)
  - 3 = Moderate (causes occasional friction)
  - 5 = Critical (blocks features, causes bugs, hurts performance)

- **Risk (1-5):** What's the likelihood this will cause problems if left unaddressed?
  - 1 = Low (isolated issue, contained scope)
  - 3 = Moderate (affects multiple parts, potential for cascading issues)
  - 5 = Critical (affects core paths, high probability of incidents)

- **Effort (1-5):** How much work to resolve? **(Inverted: 6-Effort)**
  - 1 = Trivial (< 2 hours)
  - 2 = Small (0.5 day)
  - 3 = Medium (1-2 days)
  - 4 = Large (3-5 days)
  - 5 = Massive (> 1 week)

**Why invert effort?** So that quick wins (low effort) have higher priority scores.

---

## Score Interpretation

| Score Range | Priority Level | Timeline |
|---|---|---|
| 35-50 | 🔴 **Critical** | Sprint 1 |
| 24-34 | 🟡 **High** | Sprint 1-2 |
| 12-23 | 🟠 **Medium** | Sprint 2-3 |
| < 12 | 🟢 **Low** | Sprint 3+ / Backlog |

---

## All Findings - Ranked by Priority Score

### Critical Priority (Score ≥ 35)

| Rank | Item | Impact | Risk | Effort | Score | Category | Duration |
|------|------|--------|------|--------|-------|----------|----------|
| 1 | Silent Error Swallowing (30 instances) | 5 | 5 | 3 | **40** | Architecture | 4 days |
| 2 | Component Test Coverage (8% → 60%) | 5 | 4 | 4 | **36** | Test Debt | 8 days |
| 3 | Hardcoded Color Values (65 instances) | 5 | 4 | 2 | **36** | Code Debt | 3 days |

### High Priority (Score 24-34)

| Rank | Item | Impact | Risk | Effort | Score | Category | Duration |
|------|------|--------|------|--------|-------|----------|----------|
| 4 | Incomplete Error Boundaries | 3 | 4 | 2 | **28** | Architecture | 2 days |
| 5 | Missing Prop Validation/TypeScript | 4 | 3 | 4 | **28** | Architecture | 3 days |
| 6 | Tight Store Coupling (getState) | 3 | 3 | 2 | **24** | Architecture | 2 days |
| 7 | Duplicate Tab Button Styling | 3 | 3 | 2 | **24** | Code Debt | 1.5 days |
| 8 | Mega-Components (809+ lines) | 4 | 2 | 3 | **24** | Infrastructure | 5 days |
| 9 | Bundle Size (864KB) | 4 | 3 | 4 | **28** | Dependency | 2 days |
| 10 | Duplicate Badge Components | 4 | 3 | 2 | **28** | Code Debt | 2 days |

### Medium Priority (Score 12-23)

| Rank | Item | Impact | Risk | Effort | Score | Category | Duration |
|------|------|--------|------|--------|-------|----------|----------|
| 11 | Missing API Contract Tests | 4 | 3 | 3 | **28** | Test Debt | 2 days |
| 12 | Duplicate Badge Color Logic | 3 | 2 | 1 | **15** | Code Debt | 1 day |
| 13 | Component API Documentation | 3 | 2 | 3 | **15** | Documentation | 2 days |
| 14 | Inconsistent Naming Conventions | 2 | 3 | 2 | **15** | Infrastructure | 1.5 days |
| 15 | No Error Handling Documentation | 2 | 2 | 1 | **12** | Documentation | 1 day |
| 16 | Dependency Versioning Strategy | 2 | 2 | 1 | **12** | Dependency | 0.5 days |

---

## Quick Reference: Implementation Order

### If You Have 1 Sprint (8 days)
1. Silent Error Swallowing → 4 days
2. Hardcoded Colors → 3 days
3. Badge Components → 1 day

**Result:** Better observability, reduced code duplication, cleaner styling.

### If You Have 2 Sprints (16 days)
1. Silent Error Swallowing → 4 days
2. Hardcoded Colors → 3 days
3. Badge Components → 2 days
4. JSDoc + Prop Validation → 2 days
5. Component Tests (Critical Path) → 3 days
6. Store Coupling Refactor → 2 days

**Result:** Better observability, cleaner codebase, improved developer experience, better testing foundation.

### If You Have 4 Sprints (32 days)
Do everything in the 2-sprint plan, plus:
1. Bundle Code Splitting → 2 days
2. Break Up Mega-Components → 5 days
3. API Contract Tests → 2 days
4. Documentation (Components, Errors, Conventions) → 3 days

**Result:** Performant app, maintainable components, comprehensive testing, documented patterns.

---

## Category Breakdown by Count & Effort

### By Category
| Category | Count | Total Effort | Avg Priority |
|----------|-------|--------------|--------------|
| Architecture Debt | 4 | 12 days | 30.25 |
| Code Debt | 4 | 8 days | 23.75 |
| Test Debt | 2 | 10 days | 32 |
| Dependency Debt | 2 | 2.5 days | 20 |
| Documentation Debt | 2 | 3 days | 13.5 |
| Infrastructure Debt | 2 | 6.5 days | 19.5 |

### By Severity
| Severity | Count | Total Effort | Timeline |
|----------|-------|--------------|----------|
| Critical (≥35) | 3 | 15 days | Sprint 1 |
| High (24-34) | 7 | 18 days | Sprint 1-2 |
| Medium (12-23) | 6 | 7 days | Sprint 2-3 |

---

## Impact Categories Explained

### Silent Error Swallowing (Impact: 5, Risk: 5)
**Why Critical?**
- Makes bugs invisible to everyone (users, developers, monitoring)
- Private browsing + normal errors conflated → losing real error signals
- 30 instances = widespread problem
- Blocks improvement in observability, incident response, debugging

**Business Impact:**
- 2-3x longer to debug production issues
- Users experience silent failures ("why didn't my preference save?")
- Accumulating technical frustration

### Test Coverage (Impact: 5, Risk: 4)
**Why Critical?**
- 7.4% test coverage = flying blind on changes
- 20 largest components untested
- 486-line DeviceTable can break without anyone knowing
- Regressions only caught in staging/production

**Business Impact:**
- Post-release bugs requiring hotfixes
- Developer fear of refactoring = slower feature work
- Onboarding risk for new team members

### Hardcoded Colors (Impact: 5, Risk: 4)
**Why Critical?**
- 65 instances of `#fff` scattered across codebase
- Makes theme switching unreliable (CSS variables exist, not used)
- Makes color system migration impossible
- Reduces consistency, hard to maintain palette

**Business Impact:**
- Dark/light mode switching incomplete
- Design changes require hunting through 20+ files
- New developers can't understand color strategy

---

## Effort Estimates Rationale

### Silent Error Swallowing (Effort: 3 = 1-2 days)
- Identify 30 instances (1 day)
- Create error handling framework (0.5 day)
- Replace instances and test (0.5 day)
- **Total: 4 days** ← Some complexity in error categorization

### Hardcoded Colors (Effort: 2 = 0.5 day)
- Create color tokens module (0.5 day)
- Search & replace 65 instances (1 day)
- Test and verify (0.5 day)
- **Total: 3 days** ← Mechanical work, straightforward

### Component Tests (Effort: 4 = 3-5 days)
- Analyze test-worthy components (0.5 day)
- Write SetupWizard tests (1 day)
- Write DeviceTable tests (1 day)
- Write EventCard tests (0.5 day)
- Debug failures and iterate (1 day)
- **Total: 8 days** ← Multiple components, complex interactions

### Bundle Code Splitting (Effort: 4 = 3-5 days)
- Identify split points (0.5 day)
- Add lazy() wrappers (0.5 day)
- Add Suspense fallbacks (0.5 day)
- Test loading states (0.5 day)
- Performance testing (0.5 day)
- Adjust chunk names and verify (0.5 day)
- **Total: 2 days** ← Relatively straightforward, well-supported by tools

### Mega-Component Breakup (Effort: 5 = >1 week)
- SetupWizard alone is 809 lines, 8 phases
- Extract each into own component
- Update imports in parent and tests
- Verify state flows correctly
- **SetupWizard alone: 3 days**
- **All 4 mega-components: 5+ days**

---

## Dependencies Between Items

```
Silent Error Swallowing
  ↓ (enables better monitoring for)
  ├─ Component Tests
  ├─ API Contract Tests
  └─ Error Boundary Improvements

Hardcoded Colors
  ↓ (enables)
  └─ Bundle Optimization (cleaner styling system)

Duplicate Components
  ↓ (enables)
  └─ Mega-Component Breakup (cleaner patterns)

JSDoc/PropTypes
  ↓ (prerequisite for)
  └─ TypeScript Migration (Q2/Q3)

Component Tests
  ↓ (enables confidence for)
  ├─ Mega-Component Breakup
  ├─ Store Coupling Refactor
  └─ Bundle Code Splitting
```

**Recommendation:** Start with Silent Error Swallowing (foundation), then run Hardcoded Colors + Badge Components in parallel (code debt), then add tests (confidence).

---

## Success Criteria

### Silent Error Swallowing
- [ ] All 30 catch blocks explicitly handle error type
- [ ] Private browsing errors silenced, others logged with context
- [ ] Error reporting integrated (Sentry/Rollbar)
- [ ] Developers can see error signals in production

### Hardcoded Colors
- [ ] All 65 `#fff` instances replaced with CSS variables or Tailwind classes
- [ ] Color tokens in centralized location
- [ ] Theme switcher works reliably
- [ ] Design review confirms visual consistency

### Component Tests
- [ ] SetupWizard phases tested (transitions, validation)
- [ ] DeviceTable filters/sorting tested
- [ ] EventCard rendering variants tested
- [ ] Store ↔ Component interactions tested
- [ ] Coverage ≥ 60%

### Bundle Code Splitting
- [ ] Main chunk < 500KB (down from 864KB)
- [ ] Analytics chunk lazy-loads when Dashboard tab opened
- [ ] Map chunk lazy-loads when MapView tab opened
- [ ] Loading states visible to user
- [ ] LCP (Largest Contentful Paint) improved by 30%+

---

**Document Version:** 1.0
**Last Updated:** 2026-04-02
