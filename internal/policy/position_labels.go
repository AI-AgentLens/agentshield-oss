package policy

import (
	"slices"

	"github.com/AI-AgentLens/agentshield/internal/analyzer"
)

// PositionLabels returns the position labels both evaluation paths hand to
// analyzer.PositionExcluded: command_position_exclude as written, plus the
// internal literal-input search_needle label when
// exclude_search_needle_over_literal_input is set (#5502, ADR-020). Written
// once so the pipeline (BuildAnalyzerPipeline) and the regex-only fallback
// (Engine.positionExcluded) cannot drift.
//
// The key carries the whole exemption, so a binary that does not know it
// (it ignores the key) decides the rule as main did. A rule that also lists
// plain `search_needle` would hand those binaries the exemption without the
// withdrawal; TestExcludeSearchNeedleOverLiteralInputStandsAlone keeps that
// out of the shipped packs. A policy-load error would be the wrong guard: it
// would turn an authoring slip into a failed policy load.
func (m Match) PositionLabels() []string {
	if !m.ExcludeSearchNeedleOverLiteralInput {
		return m.CommandPositionExclude
	}
	if slices.Contains(m.CommandPositionExclude, analyzer.LabelPosSearchNeedleLiteralInput) {
		return m.CommandPositionExclude
	}
	out := make([]string, 0, len(m.CommandPositionExclude)+1)
	out = append(out, m.CommandPositionExclude...)
	return append(out, analyzer.LabelPosSearchNeedleLiteralInput)
}
