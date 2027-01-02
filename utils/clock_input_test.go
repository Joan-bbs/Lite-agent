package utils

import "testing"

func TestResetClockInput(t *testing.T) {
	for _, s := range []string{"12:30abc", "1x:02", "12:03:04Z", "+1:30", "00:001", "12: 5", "24:00"} {
		if _, _, _, err := ParseResetClock(s); err == nil {
			t.Errorf("accepted invalid clock %q", s)
		}
	}
	if h, m, s, err := ParseResetClock(" 7:8:9 "); err != nil || h != 7 || m != 8 || s != 9 {
		t.Fatal("valid clock rejected")
	}
}
