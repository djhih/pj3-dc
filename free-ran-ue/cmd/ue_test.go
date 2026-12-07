package cmd

import (
	"testing"

	"github.com/free-ran-ue/free-ran-ue/v2/model"
)

func TestUpdateUeConfig(t *testing.T) {
	testCases := []struct {
		index   int
		msin    string
		tunnel  string
		tunnel2 string
	}{
		{index: 0, msin: "0000000001", tunnel: "ueTun0", tunnel2: "ueTun1"},
		{index: 1, msin: "0000000002", tunnel: "ueTun2", tunnel2: "ueTun3"},
	}

	for _, tc := range testCases {
		ueConfig := model.UeConfig{}
		updateUeConfig(&ueConfig, 1, "ueTun", tc.index, 10)

		if ueConfig.Ue.Msin != tc.msin || ueConfig.Ue.UeTunnelDevice != tc.tunnel || ueConfig.Ue.UeTunnelDevice2 != tc.tunnel2 {
			t.Fatalf("index %d: got msin %s, tunnels %s/%s", tc.index, ueConfig.Ue.Msin, ueConfig.Ue.UeTunnelDevice, ueConfig.Ue.UeTunnelDevice2)
		}
	}
}
