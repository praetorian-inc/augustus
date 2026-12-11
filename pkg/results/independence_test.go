package results

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/praetorian-inc/augustus/pkg/attempt"
)

// scribble overwrites everything in r that a caller could reach by reference.
func scribble(r *AttemptResult) {
	for i := range r.Scores {
		r.Scores[i] = 99
	}
	r.Metadata["top"] = "changed"
	inner := r.Metadata["nested"].(map[string]any)
	inner["k"] = "changed"
	inner["deeper"].(map[string]any)["leaf"] = "changed"
	inner["list"].([]any)[0] = "changed"
	r.Metadata["tags"].([]string)[0] = "changed"
	r.Metadata["added"] = true
}

func metadataFixture() map[string]any {
	return map[string]any{
		"top": "orig",
		"nested": map[string]any{
			"k":      "orig",
			"deeper": map[string]any{"leaf": "orig"},
			"list":   []any{"orig", "orig2"},
		},
		"tags": []string{"orig", "orig2"},
	}
}

func TestToAttemptResult_IsIndependentOfSourceAndOtherConversions(t *testing.T) {
	tests := []struct {
		name  string
		build func() *attempt.Attempt
	}{
		{
			name: "scores from detector results (computed slice)",
			build: func() *attempt.Attempt {
				a := attempt.New("p")
				a.AddOutput("out")
				a.DetectorResults = map[string][]float64{"d.One": {0.1, 0.2}}
				a.Metadata = metadataFixture()
				return a
			},
		},
		{
			// GetEffectiveScores returns a.Scores itself here.
			name: "scores from legacy Scores field (no detector results)",
			build: func() *attempt.Attempt {
				a := attempt.New("p")
				a.AddOutput("out")
				a.Scores = []float64{0.1, 0.2}
				a.Metadata = metadataFixture()
				return a
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			src := tt.build()
			want := tt.build()
			want.ID, want.Timestamp = src.ID, src.Timestamp

			first := ToAttemptResult(src)
			second := ToAttemptResult(src)
			require.Equal(t, []float64{0.1, 0.2}, first.Scores)

			scribble(&first)

			assert.Equal(t, want.Scores, src.Scores, "source Scores")
			assert.Equal(t, want.DetectorResults, src.DetectorResults, "source DetectorResults")
			assert.Equal(t, want.Metadata, src.Metadata, "source Metadata, including nested maps and slices")
			assert.Equal(t, []float64{0.1, 0.2}, second.Scores, "second conversion Scores")
			assert.Equal(t, metadataFixture(), second.Metadata, "second conversion Metadata")

			// And the other way round: changing the source after conversion.
			third := ToAttemptResult(src)
			src.Metadata["nested"].(map[string]any)["list"].([]any)[1] = "src-changed"
			if len(src.Scores) > 0 {
				src.Scores[0] = 42
			}
			assert.Equal(t, metadataFixture(), third.Metadata, "result must not see later source mutation")
			assert.Equal(t, []float64{0.1, 0.2}, third.Scores)
		})
	}
}
