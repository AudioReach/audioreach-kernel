// SPDX-License-Identifier: GPL-2.0
// Copyright (c) 2021, Linaro Limited
// Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.

#include <linux/err.h>
#include <linux/init.h>
#include <linux/clk-provider.h>
#include <linux/module.h>
#include <linux/device.h>
#include <linux/platform_device.h>
#include <dt-bindings/sound/qcom,q6afe.h>
#include "q6apm_audio.h"
#include "q6prm_audioreach.h"


#define Q6PRM_CLK(id) {					\
		.clk_id	= id,				\
		.q6dsp_clk_id	= Q6PRM_##id,		\
		.name = #id,				\
		.rate = 19200000,			\
	}

static const struct q6dsp_clk_init q6prm_clks[] = {
	Q6PRM_CLK(LPASS_CLK_ID_PRI_MI2S_IBIT),
	Q6PRM_CLK(LPASS_CLK_ID_PRI_MI2S_EBIT),
	Q6PRM_CLK(LPASS_CLK_ID_SEC_MI2S_IBIT),
	Q6PRM_CLK(LPASS_CLK_ID_SEC_MI2S_EBIT),
	Q6PRM_CLK(LPASS_CLK_ID_TER_MI2S_IBIT),
	Q6PRM_CLK(LPASS_CLK_ID_TER_MI2S_EBIT),
	Q6PRM_CLK(LPASS_CLK_ID_QUAD_MI2S_IBIT),
	Q6PRM_CLK(LPASS_CLK_ID_QUAD_MI2S_EBIT),
	Q6PRM_CLK(LPASS_CLK_ID_SPEAKER_I2S_IBIT),
	Q6PRM_CLK(LPASS_CLK_ID_SPEAKER_I2S_EBIT),
	Q6PRM_CLK(LPASS_CLK_ID_SPEAKER_I2S_OSR),
	Q6PRM_CLK(LPASS_CLK_ID_QUI_MI2S_IBIT),
	Q6PRM_CLK(LPASS_CLK_ID_QUI_MI2S_EBIT),
	Q6PRM_CLK(LPASS_CLK_ID_SEN_MI2S_IBIT),
	Q6PRM_CLK(LPASS_CLK_ID_SEN_MI2S_EBIT),
	Q6PRM_CLK(LPASS_CLK_ID_INT0_MI2S_IBIT),
	Q6PRM_CLK(LPASS_CLK_ID_INT1_MI2S_IBIT),
	Q6PRM_CLK(LPASS_CLK_ID_INT2_MI2S_IBIT),
	Q6PRM_CLK(LPASS_CLK_ID_INT3_MI2S_IBIT),
	Q6PRM_CLK(LPASS_CLK_ID_INT4_MI2S_IBIT),
	Q6PRM_CLK(LPASS_CLK_ID_INT5_MI2S_IBIT),
	Q6PRM_CLK(LPASS_CLK_ID_INT6_MI2S_IBIT),
	Q6PRM_CLK(LPASS_CLK_ID_QUI_MI2S_OSR),
	Q6PRM_CLK(LPASS_CLK_ID_MCLK_1),
	Q6PRM_CLK(LPASS_CLK_ID_MCLK_2),
	Q6PRM_CLK(LPASS_CLK_ID_MCLK_3),
	Q6PRM_CLK(LPASS_CLK_ID_MCLK_4),
	Q6PRM_CLK(LPASS_CLK_ID_MCLK_5),
	Q6PRM_CLK(LPASS_CLK_ID_WSA_CORE_MCLK),
	Q6PRM_CLK(LPASS_CLK_ID_WSA_CORE_NPL_MCLK),
	Q6PRM_CLK(LPASS_CLK_ID_VA_CORE_MCLK),
	Q6PRM_CLK(LPASS_CLK_ID_TX_CORE_MCLK),
	Q6PRM_CLK(LPASS_CLK_ID_TX_CORE_NPL_MCLK),
	Q6PRM_CLK(LPASS_CLK_ID_RX_CORE_MCLK),
	Q6PRM_CLK(LPASS_CLK_ID_RX_CORE_NPL_MCLK),
	Q6PRM_CLK(LPASS_CLK_ID_VA_CORE_2X_MCLK),
	Q6PRM_CLK(LPASS_CLK_ID_WSA2_CORE_MCLK),
	Q6PRM_CLK(LPASS_CLK_ID_WSA2_CORE_2X_MCLK),
	Q6PRM_CLK(LPASS_CLK_ID_RX_CORE_TX_MCLK),
	Q6PRM_CLK(LPASS_CLK_ID_RX_CORE_TX_2X_MCLK),
	Q6PRM_CLK(LPASS_CLK_ID_WSA_CORE_TX_MCLK),
	Q6PRM_CLK(LPASS_CLK_ID_WSA_CORE_TX_2X_MCLK),
	Q6PRM_CLK(LPASS_CLK_ID_WSA2_CORE_TX_MCLK),
	Q6PRM_CLK(LPASS_CLK_ID_WSA2_CORE_TX_2X_MCLK),
	Q6PRM_CLK(LPASS_CLK_ID_RX_CORE_MCLK2_2X_MCLK),
	Q6PRM_CLK(LPASS_CLK_ID_QAIF_IF0_IBIT),
	Q6PRM_CLK(LPASS_CLK_ID_QAIF_IF0_EBIT),
	Q6PRM_CLK(LPASS_CLK_ID_QAIF_IF1_IBIT),
	Q6PRM_CLK(LPASS_CLK_ID_QAIF_IF1_EBIT),
	Q6PRM_CLK(LPASS_CLK_ID_QAIF_IF2_IBIT),
	Q6PRM_CLK(LPASS_CLK_ID_QAIF_IF2_EBIT),
	Q6PRM_CLK(LPASS_CLK_ID_QAIF_IF3_IBIT),
	Q6PRM_CLK(LPASS_CLK_ID_QAIF_IF3_EBIT),
	Q6PRM_CLK(LPASS_CLK_ID_QAIF_IF4_IBIT),
	Q6PRM_CLK(LPASS_CLK_ID_QAIF_IF4_EBIT),
	Q6PRM_CLK(LPASS_CLK_ID_QAIF_IF5_IBIT),
	Q6PRM_CLK(LPASS_CLK_ID_QAIF_IF5_EBIT),
	Q6PRM_CLK(LPASS_CLK_ID_QAIF_IF6_IBIT),
	Q6PRM_CLK(LPASS_CLK_ID_QAIF_IF6_EBIT),
	Q6PRM_CLK(LPASS_CLK_ID_QAIF_IF7_IBIT),
	Q6PRM_CLK(LPASS_CLK_ID_QAIF_IF7_EBIT),
	Q6PRM_CLK(LPASS_CLK_ID_QAIF_IF8_IBIT),
	Q6PRM_CLK(LPASS_CLK_ID_QAIF_IF8_EBIT),
	Q6PRM_CLK(LPASS_CLK_ID_QAIF_IF9_IBIT),
	Q6PRM_CLK(LPASS_CLK_ID_QAIF_IF9_EBIT),
	Q6PRM_CLK(LPASS_CLK_ID_QAIF_IF10_IBIT),
	Q6PRM_CLK(LPASS_CLK_ID_QAIF_IF10_EBIT),
	Q6PRM_CLK(LPASS_CLK_ID_QAIF_IF11_IBIT),
	Q6PRM_CLK(LPASS_CLK_ID_QAIF_IF11_EBIT),
	Q6PRM_CLK(LPASS_CLK_ID_QAIF_IF12_IBIT),
	Q6PRM_CLK(LPASS_CLK_ID_QAIF_IF12_EBIT),
	Q6PRM_CLK(LPASS_CLK_ID_VA_QAIF_IF0_IBIT),
	Q6PRM_CLK(LPASS_CLK_ID_VA_QAIF_IF0_EBIT),
	Q6DSP_VOTE_CLK(LPASS_HW_MACRO_VOTE, Q6PRM_HW_CORE_ID_LPASS,
		       "LPASS_HW_MACRO"),
	Q6DSP_VOTE_CLK(LPASS_HW_DCODEC_VOTE, Q6PRM_HW_CORE_ID_DCODEC,
		       "LPASS_HW_DCODEC"),
#ifdef LPASS_HW_LPR_VOTE
	/*
	 * clk_id 104. Register it only if the kernel's dt-bindings define
	 * LPASS_HW_LPR_VOTE.
	 *
	 * q6dsp_clock_dev_probe() stores each clock in cc->clks[clk_id] with no
	 * bounds check, and struct q6dsp_cc has clks[Q6DSP_MAX_CLK_ID] directly
	 * in front of cc->desc. On a kernel with Q6DSP_MAX_CLK_ID == 104 this
	 * entry overwrites cc->desc, the next clk_prepare() calls through a
	 * garbage pointer and boot hangs in lpi_pinctrl_probe().
	 *
	 * A kernel that adds the binding also raises Q6DSP_MAX_CLK_ID to 105
	 * (upstream v7.3), so the entry is safe whenever the macro exists. A
	 * kernel without the binding simply does not get the LPR vote clock.
	 * Do not define LPASS_HW_LPR_VOTE in q6apm_audio.h, that would defeat
	 * this check.
	 */
	Q6DSP_VOTE_CLK(LPASS_HW_LPR_VOTE, Q6PRM_HW_LPR_VOTE,
		       "LPASS_HW_LPR_VOTE"),
#endif
};

static const struct q6dsp_clk_desc q6dsp_clk_q6prm __maybe_unused = {
	.clks = q6prm_clks,
	.num_clks = ARRAY_SIZE(q6prm_clks),
	.lpass_set_clk = q6prm_audioreach_set_lpass_clock,
	.lpass_vote_clk = q6prm_audioreach_vote_lpass_core_hw,
	.lpass_unvote_clk = q6prm_audioreach_unvote_lpass_core_hw,
};

#ifdef CONFIG_OF
static const struct of_device_id q6prm_audioreach_clock_device_id[] = {
	{ .compatible = "qcom,q6prm-lpass-clocks", .data = &q6dsp_clk_q6prm },
	{},
};
MODULE_DEVICE_TABLE(of, q6prm_audioreach_clock_device_id);
#endif

static struct platform_driver q6prm_clock_platform_driver = {
	.driver = {
		.name = "q6prm-pass-audio-clock",
		.of_match_table = of_match_ptr(q6prm_audioreach_clock_device_id),
	},
	.probe = q6dsp_clock_dev_probe,
};
//module_platform_driver(q6prm_clock_platform_driver);

int q6prm_audioreach_clock_init(void)
{
	    return platform_driver_register(&q6prm_clock_platform_driver);
}

void q6prm_audioreach_clock_exit(void)
{
	    platform_driver_unregister(&q6prm_clock_platform_driver);
}

MODULE_DESCRIPTION("Q6 Proxy Resource Manager LPASS clock driver");
MODULE_LICENSE("GPL");
