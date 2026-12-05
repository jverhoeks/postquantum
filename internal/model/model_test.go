package model

import "testing"

func TestSummarizeCountsAlarmOnce(t *testing.T) {
	run := &Run{}
	run.AddScore(Score{Band: "alarm", Family: "pq", Alarm: true, Points: 35})
	run.Summarize()
	if run.Summary["alarm"] != 1 || run.Summary["scores"] != 1 || run.Summary["pq"] != 1 {
		t.Fatalf("%v", run.Summary)
	}
}
