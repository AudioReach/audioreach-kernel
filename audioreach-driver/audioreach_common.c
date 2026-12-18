// SPDX-License-Identifier: GPL-2.0
// Copyright (c) 2022, Linaro Limited
// Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.

#include <linux/module.h>
#include <linux/of.h>
#include <linux/platform_device.h>
#include <linux/string.h>
#include <sound/soc.h>
#include <sound/soc-dapm.h>
#include <sound/pcm.h>
#include <sound/pcm_params.h>
#include <linux/soundwire/sdw.h>
#include <sound/jack.h>
#include <linux/input-event-codes.h>
#include <sound/simple_card_utils.h>
#include "q6apm_audio.h"
#include "q6prm_audioreach.h"

#define AFE_PORT_MAX	(AIF_TDM_TX_12 + 1)
#define NAME_SIZE	32
#define LRCLK_SYSCLK 1
#define I2S_MCLKFS 256

#define ADAU1977_SYSCLK 0
#define ADAU1977_SYSCLK_SRC_LRCLK 1

#define I2S_MCLK_RATE(rate) \
	((rate) * (I2S_MCLKFS))
#define I2S_BIT_RATE(rate, channels, format) \
	((rate) * (channels) * (format))

/* Optional per-link settings, keyed by the CPU DAI ID. */
struct audioreach_dai_config {
	unsigned int id;
	unsigned int backend_id;
	unsigned int codec_sysclk;
	unsigned int slots;
	enum snd_jack_types jack_type;
	unsigned int dp_jack_id;
};

struct snd_soc_common {
	const char *driver_name;
	const struct audioreach_dai_config *dai_configs;
	size_t num_dai_configs;
	const struct snd_soc_dapm_widget *dapm_widgets;
	int num_dapm_widgets;
	const struct snd_soc_dapm_route *dapm_routes;
	int num_dapm_routes;
	const struct snd_kcontrol_new *controls;
	int num_controls;
	int (*snd_hw_params)(struct snd_pcm_substream *substream,
			     struct snd_pcm_hw_params *params);
	int (*snd_init)(struct snd_soc_pcm_runtime *rtd);
	unsigned int codec_dai_fmt;
	int num_wsa_spkr;
	bool codec_sysclk_set;
	bool mi2s_mclk_enable;
	bool mi2s_bclk_enable;
	bool qaif_interface;
	bool qaif_va_link;
	bool wcd_jack;
};

struct qcs6490_snd_data {
	bool stream_prepared[AFE_PORT_MAX];
	struct snd_soc_card *card;
	struct sdw_stream_runtime *sruntime[AFE_PORT_MAX];
	struct snd_soc_jack jack;
	struct snd_soc_jack dp_jack[8];
	struct snd_soc_common *snd_soc_common_priv;
	bool jack_setup;
	bool wsa_pa_unmuted;
};

struct qcom_snd_common_data {
	struct qcom_snd_dailink_data *link_data;
};

static const struct audioreach_dai_config *
audioreach_get_dai_config(const struct snd_soc_common *common, unsigned int id)
{
	size_t i;

	if (!common)
		return NULL;

	for (i = 0; i < common->num_dai_configs; i++) {
		if (common->dai_configs[i].id == id)
			return &common->dai_configs[i];
	}

	return NULL;
}

static struct snd_soc_jack_pin qcs6490_headset_jack_pins[] = {
	/* Headset */
	{
		.pin = "Mic Jack",
		.mask = SND_JACK_MICROPHONE,
	},
	{
		.pin = "Headphone Jack",
		.mask = SND_JACK_HEADPHONE,
	},
};

static void qcs6490_wsa_mute_all(struct snd_soc_card *card, int mute)
{
	struct snd_soc_pcm_runtime *rtd;
	struct snd_soc_dai *cpu_dai, *codec_dai;
	int i, ret;

	for_each_card_rtds(card, rtd) {
		cpu_dai = snd_soc_rtd_to_cpu(rtd, 0);
		if (cpu_dai->id != WSA_CODEC_DMA_RX_0 &&
		    cpu_dai->id != WSA_CODEC_DMA_RX_1)
			continue;

		for_each_rtd_codec_dais(rtd, i, codec_dai) {
			if (!codec_dai->component || !codec_dai->driver ||
			    !codec_dai->driver->ops ||
			    !codec_dai->driver->ops->mute_stream)
				continue;

			ret = codec_dai->driver->ops->mute_stream(codec_dai, mute,
						SNDRV_PCM_STREAM_PLAYBACK);
			if (ret && ret != -ENOTSUPP)
				dev_warn(card->dev,
					 "mute_stream failed on %s: %d\n",
					 codec_dai->name, ret);
		}
	}
}

static int qcs6490_wsa_pa_event(struct snd_soc_dapm_widget *w,
				struct snd_kcontrol *kcontrol,
				int event)
{
	struct snd_soc_card *card = snd_soc_dapm_to_card(w->dapm);
	struct qcs6490_snd_data *data = snd_soc_card_get_drvdata(card);
	bool rx_prep;
	int mute;

	switch (event) {
	case SND_SOC_DAPM_POST_PMU:
		mute = 0;
		break;
	case SND_SOC_DAPM_PRE_PMD:
		mute = 1;
		break;
	default:
		return 0;
	}

	rx_prep = data->stream_prepared[WSA_CODEC_DMA_RX_0] ||
		  data->stream_prepared[WSA_CODEC_DMA_RX_1];

	if (!rx_prep || data->wsa_pa_unmuted == !mute)
		return 0;

	data->wsa_pa_unmuted = !mute;

	qcs6490_wsa_mute_all(card, mute);

	return 0;
}

static struct snd_soc_dapm_widget qcs6490_dapm_widgets[] = {
	SND_SOC_DAPM_HP("Headphone Jack", NULL),
	SND_SOC_DAPM_MIC("Mic Jack", NULL),
	SND_SOC_DAPM_SPK("DP0 Jack", NULL),
	SND_SOC_DAPM_SPK("DP1 Jack", NULL),
	SND_SOC_DAPM_SPK("DP2 Jack", NULL),
	SND_SOC_DAPM_SPK("DP3 Jack", NULL),
	SND_SOC_DAPM_SPK("DP4 Jack", NULL),
	SND_SOC_DAPM_SPK("DP5 Jack", NULL),
	SND_SOC_DAPM_SPK("DP6 Jack", NULL),
	SND_SOC_DAPM_SPK("DP7 Jack", NULL),
	SND_SOC_DAPM_SPK("SpkrLeft Speaker", NULL),
	SND_SOC_DAPM_SPK("SpkrRight Speaker", NULL),
	SND_SOC_DAPM_PRE("WSA PA Pre", qcs6490_wsa_pa_event),
	SND_SOC_DAPM_POST("WSA PA Post", qcs6490_wsa_pa_event),

};

static const struct snd_soc_dapm_route qcs6490_dapm_routes[] = {
	{ "SpkrLeft Speaker", NULL, "SpkrLeft SPKR" },
	{ "SpkrRight Speaker", NULL, "SpkrRight SPKR" },
};

static const struct snd_soc_dapm_widget headset_dapm_widgets[] = {
	SND_SOC_DAPM_HP("Headphone Jack", NULL),
	SND_SOC_DAPM_MIC("Mic Jack", NULL),
};

static const struct snd_soc_dapm_widget shikra_iqs_dapm_widgets[] = {
	SND_SOC_DAPM_HP("Headphone", NULL),
	SND_SOC_DAPM_MIC("Headset Mic", NULL),
	SND_SOC_DAPM_MIC("Int Mic", NULL),
	SND_SOC_DAPM_SPK("Speaker", NULL),
};

static const struct snd_kcontrol_new shikra_iqs_controls[] = {
	SOC_DAPM_PIN_SWITCH("Headset Mic"),
	SOC_DAPM_PIN_SWITCH("Headphone"),
	SOC_DAPM_PIN_SWITCH("Int Mic"),
	SOC_DAPM_PIN_SWITCH("Speaker"),
};

static struct snd_soc_dapm_widget glymur_dapm_widgets[] = {
	SND_SOC_DAPM_HP("Headphone Jack", NULL),
	SND_SOC_DAPM_MIC("Mic Jack", NULL),
	SND_SOC_DAPM_SPK("DP0 Jack", NULL),
	SND_SOC_DAPM_SPK("DP1 Jack", NULL),
	SND_SOC_DAPM_SPK("DP2 Jack", NULL),
	SND_SOC_DAPM_SPK("DP3 Jack", NULL),
	SND_SOC_DAPM_SPK("DP4 Jack", NULL),
	SND_SOC_DAPM_SPK("DP5 Jack", NULL),
	SND_SOC_DAPM_SPK("DP6 Jack", NULL),
	SND_SOC_DAPM_SPK("DP7 Jack", NULL),
	SND_SOC_DAPM_SPK("WooferLeft Speaker", NULL),
	SND_SOC_DAPM_SPK("TweeterLeft Speaker", NULL),
	SND_SOC_DAPM_SPK("WooferRight Speaker", NULL),
	SND_SOC_DAPM_SPK("TweeterRight Speaker", NULL),
	SND_SOC_DAPM_PRE("WSA PA Pre", qcs6490_wsa_pa_event),
	SND_SOC_DAPM_POST("WSA PA Post", qcs6490_wsa_pa_event),
};

static const struct snd_soc_dapm_route glymur_dapm_routes[] = {
	{ "WooferLeft Speaker", NULL, "WooferLeft SPKR" },
	{ "TweeterLeft Speaker", NULL, "TweeterLeft SPKR" },
	{ "WooferRight Speaker", NULL, "WooferRight SPKR" },
	{ "TweeterRight Speaker", NULL, "TweeterRight SPKR" },
};

static struct snd_soc_dapm_widget sa8775p_dapm_widgets[] = {
	SND_SOC_DAPM_HP("Headphone Jack", NULL),
	SND_SOC_DAPM_MIC("Mic Jack", NULL),
	SND_SOC_DAPM_SPK("DP0 Jack", NULL),
	SND_SOC_DAPM_SPK("DP1 Jack", NULL),
	SND_SOC_DAPM_SPK("DP2 Jack", NULL),
	SND_SOC_DAPM_SPK("DP3 Jack", NULL),
	SND_SOC_DAPM_SPK("DP4 Jack", NULL),
	SND_SOC_DAPM_SPK("DP5 Jack", NULL),
	SND_SOC_DAPM_SPK("DP6 Jack", NULL),
	SND_SOC_DAPM_SPK("DP7 Jack", NULL),
};

static const struct snd_kcontrol_new max98090_controls[] = {
	SOC_DAPM_PIN_SWITCH("Headset Mic12"),
	SOC_DAPM_PIN_SWITCH("Headset Mic34"),
	SOC_DAPM_PIN_SWITCH("Headset Mic56"),
	SOC_DAPM_PIN_SWITCH("Headphone"),
	SOC_DAPM_PIN_SWITCH("Speaker"),
	SOC_DAPM_PIN_SWITCH("Receiver"),
	SOC_DAPM_PIN_SWITCH("Int Mic"),
};

static const struct snd_soc_dapm_widget max98090_dapm_widgets[] = {
	SND_SOC_DAPM_HP("Headphone Jack", NULL),
	SND_SOC_DAPM_MIC("Mic Jack", NULL),
	SND_SOC_DAPM_HP("Headphone", NULL),
	SND_SOC_DAPM_MIC("Headset Mic12", NULL),
	SND_SOC_DAPM_MIC("Headset Mic34", NULL),
	SND_SOC_DAPM_MIC("Headset Mic56", NULL),
	SND_SOC_DAPM_MIC("Int Mic", NULL),
	SND_SOC_DAPM_SPK("Receiver", NULL),
	SND_SOC_DAPM_SPK("Speaker", NULL),
};

static const struct snd_soc_dapm_widget talos_lyra_dapm_widgets[] = {
	SND_SOC_DAPM_HP("Headphone", NULL),
	SND_SOC_DAPM_MIC("Headset Mic12", NULL),
	SND_SOC_DAPM_MIC("Headset Mic56", NULL),
	SND_SOC_DAPM_MIC("Headset Mic34", NULL),
	SND_SOC_DAPM_SPK("Receiver", NULL),
	SND_SOC_DAPM_SPK("Speaker", NULL),
};

static const struct snd_soc_dapm_route talos_lyra_dapm_routes[] = {
	{"IN12", NULL, "Headset Mic12"},
	{"Headset Mic12", NULL, "MICBIAS"},
	{"IN34", NULL, "Headset Mic34"},
	{"Headset Mic34", NULL, "MICBIAS"},
	{"IN56", NULL, "Headset Mic56"},
	{"Headset Mic56", NULL, "MICBIAS"},
	{"Headphone", NULL, "HPL"},
	{"Headphone", NULL, "HPR"},
	{"Receiver", NULL, "RCVL"},
	{"Receiver", NULL, "RCVR"},
	{"Speaker", NULL, "SPKL"},
	{"Speaker", NULL, "SPKR"},
};

static const struct snd_kcontrol_new talos_lyra_max98090_controls[] = {
	SOC_DAPM_PIN_SWITCH("Headset Mic12"),
	SOC_DAPM_PIN_SWITCH("Headset Mic34"),
	SOC_DAPM_PIN_SWITCH("Headset Mic56"),
	SOC_DAPM_PIN_SWITCH("Headphone"),
	SOC_DAPM_PIN_SWITCH("Receiver"),
	SOC_DAPM_PIN_SWITCH("Speaker"),
};

static inline int qcs6490_get_mclk_freq(struct snd_pcm_hw_params *params)
{
	int rate = params_rate(params);

	switch (rate) {
	case 11025:
	case 44100:
	case 88200:
		return I2S_MCLK_RATE(44100);
	default:
		break;
	}

	return I2S_MCLK_RATE(rate);
}
static inline int qcs6490_get_bclk_freq(struct snd_pcm_hw_params *params)
{
	return I2S_BIT_RATE(params_rate(params),
			    params_channels(params),
			    snd_pcm_format_width(params_format(params)));
}

static int qcs6490_snd_sdw_startup(struct snd_pcm_substream *substream)
{
	struct snd_soc_pcm_runtime *rtd = snd_soc_substream_to_rtd(substream);
	struct snd_soc_dai *cpu_dai = snd_soc_rtd_to_cpu(rtd, 0);
	u32 rx_ch[SDW_MAX_PORTS], tx_ch[SDW_MAX_PORTS];
	struct sdw_stream_runtime *sruntime;
	struct snd_soc_dai *codec_dai;
	u32 rx_ch_cnt = 0, tx_ch_cnt = 0;
	int ret, i, j;

	sruntime = sdw_alloc_stream(cpu_dai->name, SDW_STREAM_PCM);
	if (!sruntime)
		return -ENOMEM;

	for_each_rtd_codec_dais(rtd, i, codec_dai) {
		ret = snd_soc_dai_set_stream(codec_dai, sruntime,
					     substream->stream);
		if (ret < 0 && ret != -ENOTSUPP) {
			dev_err(rtd->dev, "Failed to set sdw stream on %s\n", codec_dai->name);
			goto err_set_stream;
		} else if (ret == -ENOTSUPP) {
			/* Ignore unsupported */
			continue;
		}

		ret = snd_soc_dai_get_channel_map(codec_dai, &tx_ch_cnt, tx_ch,
						  &rx_ch_cnt, rx_ch);
		if (ret != 0 && ret != -ENOTSUPP) {
			dev_err(rtd->dev, "Failed to get codec chan map %s\n", codec_dai->name);
			goto err_set_stream;
		} else if (ret == -ENOTSUPP) {
			/* Ignore unsupported */
			continue;
		}
	}

	switch (cpu_dai->id) {
	case RX_CODEC_DMA_RX_0:
	case TX_CODEC_DMA_TX_3:
	case VA_CODEC_DMA_TX_1:
		if (tx_ch_cnt || rx_ch_cnt) {
			for_each_rtd_codec_dais(rtd, j, codec_dai) {
				ret = snd_soc_dai_set_channel_map(codec_dai,
								  tx_ch_cnt, tx_ch,
								  rx_ch_cnt, rx_ch);
				if (ret != 0 && ret != -ENOTSUPP)
					goto err_set_stream;
			}
		}
	}

	return 0;

err_set_stream:
	sdw_release_stream(sruntime);

	return ret;
}

static int qcs6490_snd_sdw_prepare(struct snd_pcm_substream *substream,
				   struct sdw_stream_runtime *sruntime,
				   bool *stream_prepared)
{
	struct snd_soc_pcm_runtime *rtd = snd_soc_substream_to_rtd(substream);
	struct snd_soc_dai *cpu_dai = snd_soc_rtd_to_cpu(rtd, 0);
	int ret;

	if (!sruntime)
		return 0;

	switch (cpu_dai->id) {
	case WSA_CODEC_DMA_RX_0:
	case WSA_CODEC_DMA_RX_1:
	case WSA_CODEC_DMA_TX_0:
	case RX_CODEC_DMA_RX_0:
	case RX_CODEC_DMA_RX_1:
	case TX_CODEC_DMA_TX_0:
	case TX_CODEC_DMA_TX_1:
	case TX_CODEC_DMA_TX_2:
	case TX_CODEC_DMA_TX_3:
	case VA_CODEC_DMA_TX_1:
		break;
	default:
		return 0;
	}

	if (*stream_prepared)
		return 0;

	ret = sdw_prepare_stream(sruntime);
	if (ret)
		return ret;

	/**
	 * NOTE: there is a strict hw requirement about the ordering of port
	 * enables and actual WSA881x PA enable. PA enable should only happen
	 * after soundwire ports are enabled if not DC on the line is
	 * accumulated resulting in Click/Pop Noise
	 * PA enable/mute are handled as part of codec DAPM and digital mute.
	 */

	ret = sdw_enable_stream(sruntime);
	if (ret) {
		sdw_deprepare_stream(sruntime);
		return ret;
	}
	*stream_prepared  = true;

	return ret;
}

static int qcs6490_snd_sdw_hw_params(struct snd_pcm_substream *substream,
				     struct snd_pcm_hw_params *params,
				     struct sdw_stream_runtime **psruntime)
{
	struct snd_soc_pcm_runtime *rtd = snd_soc_substream_to_rtd(substream);
	struct snd_soc_dai *codec_dai;
	struct snd_soc_dai *cpu_dai = snd_soc_rtd_to_cpu(rtd, 0);
	struct sdw_stream_runtime *sruntime;
	int i;

	switch (cpu_dai->id) {
	case WSA_CODEC_DMA_RX_0:
	case WSA_CODEC_DMA_TX_0:
	case RX_CODEC_DMA_RX_0:
	case RX_CODEC_DMA_RX_1:
	case TX_CODEC_DMA_TX_0:
	case TX_CODEC_DMA_TX_1:
	case TX_CODEC_DMA_TX_2:
	case TX_CODEC_DMA_TX_3:
	case VA_CODEC_DMA_TX_1:
		for_each_rtd_codec_dais(rtd, i, codec_dai) {
			sruntime = snd_soc_dai_get_stream(codec_dai, substream->stream);
			if (sruntime != ERR_PTR(-ENOTSUPP))
				*psruntime = sruntime;
		}
		break;
	}

	return 0;
}

static int qcs6490_snd_sdw_hw_free(struct snd_pcm_substream *substream,
				   struct sdw_stream_runtime *sruntime,
				   bool *stream_prepared)
{
	struct snd_soc_pcm_runtime *rtd = snd_soc_substream_to_rtd(substream);
	struct snd_soc_dai *cpu_dai = snd_soc_rtd_to_cpu(rtd, 0);

	switch (cpu_dai->id) {
	case WSA_CODEC_DMA_RX_0:
	case WSA_CODEC_DMA_RX_1:
	case WSA_CODEC_DMA_TX_0:
	case RX_CODEC_DMA_RX_0:
	case RX_CODEC_DMA_RX_1:
	case TX_CODEC_DMA_TX_0:
	case TX_CODEC_DMA_TX_1:
	case TX_CODEC_DMA_TX_2:
	case TX_CODEC_DMA_TX_3:
	case VA_CODEC_DMA_TX_1:
		if (sruntime && *stream_prepared) {
			sdw_disable_stream(sruntime);
			sdw_deprepare_stream(sruntime);
			*stream_prepared = false;
		}
		break;
	default:
		break;
	}

	return 0;
}

static void qcs6490_snd_shutdown(struct snd_pcm_substream *substream)
{
	struct snd_soc_pcm_runtime *rtd = snd_soc_substream_to_rtd(substream);
	struct snd_soc_dai *cpu_dai = snd_soc_rtd_to_cpu(rtd, 0);
	struct qcs6490_snd_data *pdata = snd_soc_card_get_drvdata(rtd->card);
	struct sdw_stream_runtime *sruntime = pdata->sruntime[cpu_dai->id];

	pdata->sruntime[cpu_dai->id] = NULL;
	sdw_release_stream(sruntime);
}

static void qcs6490_snd_exit(struct snd_soc_pcm_runtime *rtd);

static int qcs6490_set_codec_jack(struct snd_soc_pcm_runtime *rtd,
				  struct snd_soc_jack *jack)
{
	struct snd_soc_card *card = rtd->card;
	struct snd_soc_dai *codec_dai;
	int rval, i;

	for_each_rtd_codec_dais(rtd, i, codec_dai) {
		rval = snd_soc_component_set_jack(codec_dai->component, jack, NULL);
		if (rval != 0 && rval != -ENOTSUPP) {
			dev_warn(card->dev, "Failed to set jack: %d\n", rval);
			/* A failed link->init is not followed by link->exit. */
			qcs6490_snd_exit(rtd);
			return rval;
		}
	}

	return 0;
}

static int qcs6490_snd_dp_jack_setup(struct snd_soc_pcm_runtime *rtd,
				     struct snd_soc_jack *dp_jack, int dp_pcm_id)
{
	char jack_name[NAME_SIZE];
	int ret;

	snprintf(jack_name, sizeof(jack_name), "DP%d Jack", dp_pcm_id);
	ret = snd_soc_card_jack_new(rtd->card, jack_name, SND_JACK_AVOUT, dp_jack);
	if (ret)
		return ret;

	return qcs6490_set_codec_jack(rtd, dp_jack);
}

static int qcs6490_snd_headset_jack_setup(struct snd_soc_pcm_runtime *rtd, bool codec_jack)
{
	struct qcs6490_snd_data *data = snd_soc_card_get_drvdata(rtd->card);
	struct snd_soc_dai *cpu_dai = snd_soc_rtd_to_cpu(rtd, 0);
	struct snd_soc_card *card = rtd->card;
	struct snd_soc_jack *jack = &data->jack;
	int rval;

	if (!data->jack_setup) {
		rval = snd_soc_card_jack_new_pins(card, "Headset Jack",
					     SND_JACK_HEADSET | SND_JACK_LINEOUT |
					     SND_JACK_MECHANICAL |
					     SND_JACK_BTN_0 | SND_JACK_BTN_1 |
					     SND_JACK_BTN_2 | SND_JACK_BTN_3 |
					     SND_JACK_BTN_4 | SND_JACK_BTN_5,
					     jack, qcs6490_headset_jack_pins,
					     ARRAY_SIZE(qcs6490_headset_jack_pins));

		if (rval < 0) {
			dev_err(card->dev, "Unable to add Headphone Jack\n");
			return rval;
		}

		snd_jack_set_key(jack->jack, SND_JACK_BTN_0, KEY_MEDIA);
		snd_jack_set_key(jack->jack, SND_JACK_BTN_1, KEY_VOICECOMMAND);
		snd_jack_set_key(jack->jack, SND_JACK_BTN_2, KEY_VOLUMEUP);
		snd_jack_set_key(jack->jack, SND_JACK_BTN_3, KEY_VOLUMEDOWN);
		data->jack_setup = true;
	}

	/* WCD codecs report jack events on their capture links only. */
	switch (cpu_dai->id) {
	case TX_CODEC_DMA_TX_0:
	case TX_CODEC_DMA_TX_1:
	case TX_CODEC_DMA_TX_2:
	case TX_CODEC_DMA_TX_3:
	case VA_CODEC_DMA_TX_1:
		break;
	default:
		if (!codec_jack)
			return 0;
	}

	return qcs6490_set_codec_jack(rtd, jack);
}

static void audioreach_get_link_name(const char **link_name, int dai_id,
				     bool qaif_interface, bool qaif_va_link)
{
	switch (dai_id) {
	case WSA_CODEC_DMA_RX_0:
		*link_name = "CODEC_DMA-LPAIF_WSA-RX-0";
		break;
	case WSA_CODEC_DMA_TX_0:
		*link_name = "CODEC_DMA-LPAIF_WSA-TX-0";
		break;
	case VA_CODEC_DMA_TX_0:
		if (qaif_va_link)
			*link_name = "CODEC_DMA-QAIF_VA-TX-0";
		else if (qaif_interface)
			*link_name = "CODEC_DMA-QAIF-TX-0";
		else
			*link_name = "CODEC_DMA-LPAIF_VA-TX-0";
		break;
	case VA_CODEC_DMA_TX_1:
		if (qaif_interface)
			*link_name = "CODEC_DMA-QAIF-TX-1";
		else
			*link_name = "CODEC_DMA-LPAIF_VA-TX-0";
		break;
	case RX_CODEC_DMA_RX_0:
		if (qaif_interface)
			*link_name = "CODEC_DMA-QAIF-RX-2";
		else
			*link_name = "CODEC_DMA-LPAIF_RXTX-RX-0";
		break;
	case RX_CODEC_DMA_RX_1:
		if (qaif_interface)
			*link_name = "CODEC_DMA-QAIF-RX-1";
		break;
	case TX_CODEC_DMA_TX_0:
		*link_name = "CODEC_DMA-LPAIF_RXTX-TX-0";
		break;
	case TX_CODEC_DMA_TX_3:
		if (qaif_interface)
			*link_name = "CODEC_DMA-QAIF-TX-0";
		else
			*link_name = "CODEC_DMA-LPAIF_RXTX-TX-3";
		break;
	case DISPLAY_PORT_RX_0:
		*link_name = "DISPLAY_PORT-RX";
		break;
	case PRIMARY_MI2S_RX:
		if (qaif_interface)
			*link_name = "QAIF-QAIF_AUD-RX-0";
		else if (strstr(*link_name, "HS"))
			*link_name = "MI2S-LPAIF_SDR-RX-PRIMARY";
		else if (strstr(*link_name, "WSA2"))
			*link_name = "MI2S-LPAIF_WSA2-RX-PRIMARY";
		else if (strstr(*link_name, "WSA"))
			*link_name = "MI2S-LPAIF_WSA-RX-PRIMARY";
		else
			*link_name = "MI2S-LPAIF-RX-PRIMARY";
		break;
	case AIF_MI2S_RX_0:
		*link_name = "QAIF-QAIF_AUD-RX-0";
		break;
	case PRIMARY_MI2S_TX:
		if (qaif_interface)
			*link_name = "QAIF-QAIF_AUD-TX-0";
		else if (strstr(*link_name, "HS"))
			*link_name = "MI2S-LPAIF_SDR-TX-PRIMARY";
		else if (strstr(*link_name, "WSA2"))
			*link_name = "MI2S-LPAIF_WSA2-TX-PRIMARY";
		else if (strstr(*link_name, "WSA"))
			*link_name = "MI2S-LPAIF_WSA-TX-PRIMARY";
		else
			*link_name = "MI2S-LPAIF-TX-PRIMARY";
		break;
	case AIF_MI2S_TX_0:
		*link_name = "QAIF-QAIF_AUD-TX-0";
		break;
	case SECONDARY_MI2S_RX:
		if (strstr(*link_name, "HS") != NULL)
			*link_name = "MI2S-LPAIF_SDR-RX-SECONDARY";
		else
			*link_name = "MI2S-LPAIF-RX-SECONDARY";
		break;
	case SECONDARY_MI2S_TX:
		if (strstr(*link_name, "HS") != NULL)
			*link_name = "MI2S-LPAIF_SDR-TX-SECONDARY";
		else
			*link_name = "MI2S-LPAIF-TX-SECONDARY";
		break;
	case TERTIARY_MI2S_RX:
	case AIF_TDM_RX_8:
		if (qaif_interface)
			*link_name = "QAIF-QAIF_AUD-RX-8";
		else if (strstr(*link_name, "HS"))
			*link_name = "MI2S-LPAIF_SDR-RX-TERTIARY";
		else
			*link_name = "MI2S-LPAIF-RX-TERTIARY";
		break;
	case TERTIARY_MI2S_TX:
	case AIF_TDM_TX_8:
		if (qaif_interface)
			*link_name = "QAIF-QAIF_AUD-TX-8";
		else if (strstr(*link_name, "HS"))
			*link_name = "MI2S-LPAIF_SDR-TX-TERTIARY";
		else
			*link_name = "MI2S-LPAIF-TX-TERTIARY";
		break;
	case SECONDARY_TDM_RX_0:
		if (qaif_interface)
			*link_name = "QAIF-QAIF_AUD-RX-2";
		break;
	case LPI_MI2S_RX_0:
		*link_name = "MI2S-LPAIF_RXTX-RX-PRIMARY";
		break;
	case LPI_MI2S_TX_0:
		*link_name = "MI2S-LPAIF_RXTX-TX-PRIMARY";
		break;
	case LPI_MI2S_RX_4:
		*link_name = "MI2S-LPAIF_WSA2-RX-PRIMARY";
		break;
	case AIF_TDM_RX_2:
		*link_name = "QAIF-QAIF_AUD-RX-2";
		break;
	case AIF_TDM_RX_1:
		if (qaif_interface)
			*link_name = "QAIF-QAIF_AUD-RX-1";
		break;
	default:
		break;
	}
}

static int qcs6490_snd_parse_of(struct snd_soc_card *card)
{
	struct device_node *np;
	struct device_node *codec = NULL;
	struct device_node *platform = NULL;
	struct device_node *cpu = NULL;
	struct device *dev = card->dev;
	struct snd_soc_dai_link *link;
	struct of_phandle_args args;
	struct snd_soc_dai_link_component *dlc;
	struct qcs6490_snd_data *data = snd_soc_card_get_drvdata(card);
	const struct snd_soc_common *common = data ? data->snd_soc_common_priv : NULL;
	const struct audioreach_dai_config *cfg;
	int ret, num_links, backend_id;

	ret = snd_soc_of_parse_card_name(card, "model");
	if (ret == 0 && !card->name)
		/* Deprecated, only for compatibility with old device trees */
		ret = snd_soc_of_parse_card_name(card, "qcom,model");
	if (ret) {
		dev_err(dev, "Error parsing card name: %d\n", ret);
		return ret;
	}

	if (of_property_present(dev->of_node, "widgets")) {
		ret = snd_soc_of_parse_audio_simple_widgets(card, "widgets");
		if (ret)
			return ret;
	}

	/* DAPM routes */
	if (of_property_present(dev->of_node, "audio-routing")) {
		ret = snd_soc_of_parse_audio_routing(card, "audio-routing");
		if (ret)
			return ret;
	}
	/* Deprecated, only for compatibility with old device trees */
	if (of_property_present(dev->of_node, "qcom,audio-routing")) {
		ret = snd_soc_of_parse_audio_routing(card, "qcom,audio-routing");
		if (ret)
			return ret;
	}

	ret = snd_soc_of_parse_pin_switches(card, "pin-switches");
	if (ret)
		return ret;

	ret = snd_soc_of_parse_aux_devs(card, "aux-devs");
	if (ret)
		return ret;

	/* Populate links */
	num_links = of_get_available_child_count(dev->of_node);

	/* Allocate the DAI link array */
	card->dai_link = devm_kcalloc(dev, num_links, sizeof(*link), GFP_KERNEL);
	if (!card->dai_link)
		return -ENOMEM;

	card->num_links = num_links;
	link = card->dai_link;

	for_each_available_child_of_node(dev->of_node, np) {
		dlc = devm_kcalloc(dev, 2, sizeof(*dlc), GFP_KERNEL);
		if (!dlc) {
			ret = -ENOMEM;
			goto err_put_np;
		}

		link->cpus	= &dlc[0];
		link->platforms	= &dlc[1];

		link->num_cpus		= 1;
		link->num_platforms	= 1;

		ret = of_property_read_string(np, "link-name", &link->name);
		if (ret) {
			dev_err(card->dev, "error getting codec dai_link name\n");
			goto err_put_np;
		}

		cpu = of_get_child_by_name(np, "cpu");
		codec = of_get_child_by_name(np, "codec");

		if (!cpu) {
			dev_err(dev, "%s: Can't find cpu DT node\n", link->name);
			ret = -EINVAL;
			goto err;
		}

		ret = snd_soc_of_get_dlc(cpu, &args, link->cpus, 0);
		if (ret) {
			dev_err_probe(card->dev, ret,
				      "%s: error getting cpu dai name\n", link->name);
			goto err;
		}

		link->id = args.args[0];
		link->platforms->of_node = link->cpus->of_node;

		if (codec) {
			ret = snd_soc_of_get_dai_link_codecs(dev, codec, link);
			if (ret < 0) {
				dev_err_probe(card->dev, ret,
					      "%s: codec dai not found\n", link->name);
				goto err;
			}

			if (link->num_codecs > 8) {
				struct snd_soc_dai_link_ch_map *ch_maps;
				int i;

				ch_maps = devm_kcalloc(dev, link->num_codecs,
						       sizeof(*ch_maps), GFP_KERNEL);
				if (!ch_maps) {
					ret = -ENOMEM;
					goto err;
				}

				for (i = 0; i < link->num_codecs; i++)
					ch_maps[i].codec = i;

				link->ch_maps = ch_maps;
			}

			if (platform) {
				/* DPCM backend */
				link->no_pcm = 1;
				link->ignore_pmdown_time = 1;
			}
		} else {
			/* DPCM frontend */
			link->codecs	 = &snd_soc_dummy_dlc;
			link->num_codecs = 1;
			link->dynamic = 1;
		}

		if (platform || !codec) {
			/* DPCM */
			link->ignore_suspend = 1;
			link->nonatomic = 1;
		}

		/* Use the DSP port for naming and keep the physical DAI ID. */
		cfg = audioreach_get_dai_config(common, link->id);
		backend_id = cfg && cfg->backend_id ? cfg->backend_id : link->id;
		audioreach_get_link_name(&link->name, backend_id,
					 common && common->qaif_interface,
					 common && common->qaif_va_link);
		link->stream_name = link->name;
		link++;

		of_node_put(cpu);
		of_node_put(codec);
		of_node_put(platform);
	}

	if (!card->dapm_widgets) {
		card->dapm_widgets = qcs6490_dapm_widgets;
		card->num_dapm_widgets = ARRAY_SIZE(qcs6490_dapm_widgets);
	}

	return 0;
err:
	of_node_put(cpu);
	of_node_put(codec);
	of_node_put(platform);
err_put_np:
	of_node_put(np);
	return ret;
}

static int qcs6490_snd_init(struct snd_soc_pcm_runtime *rtd)
{
	struct qcs6490_snd_data *data = snd_soc_card_get_drvdata(rtd->card);
	struct snd_soc_dai *cpu_dai = snd_soc_rtd_to_cpu(rtd, 0);
	struct snd_soc_card *card = rtd->card;
	const struct audioreach_dai_config *cfg;
	int dp_pcm_id = -1;
	int ret;

	if (data->snd_soc_common_priv->snd_init) {
		ret = data->snd_soc_common_priv->snd_init(rtd);
		if (ret)
			return ret;
	}
	switch (cpu_dai->id) {
	case WSA_CODEC_DMA_RX_0:
	case WSA_CODEC_DMA_RX_1:
		/*
		 * Set limit of -3 dB on Digital Volume and 0 dB on PA Volume
		 * to reduce the risk of speaker damage until we have active
		 * speaker protection in place.
		 */
		if (data->snd_soc_common_priv->num_wsa_spkr == 4) {
			snd_soc_limit_volume(card, "WSA WSA_RX0 Digital Volume", 81);
			snd_soc_limit_volume(card, "WSA WSA_RX1 Digital Volume", 81);
			snd_soc_limit_volume(card, "WSA2 WSA_RX0 Digital Volume", 81);
			snd_soc_limit_volume(card, "WSA2 WSA_RX1 Digital Volume", 81);
			snd_soc_limit_volume(card, "SpkrLeft PA Volume", 6);
			snd_soc_limit_volume(card, "SpkrRight PA Volume", 6);
			snd_soc_limit_volume(card, "WooferLeft PA Volume", 6);
			snd_soc_limit_volume(card, "TweeterLeft PA Volume", 6);
			snd_soc_limit_volume(card, "WooferRight PA Volume", 6);
			snd_soc_limit_volume(card, "TweeterRight PA Volume", 6);
		} else {
			snd_soc_limit_volume(card, "WSA_RX0 Digital Volume", 81);
			snd_soc_limit_volume(card, "WSA_RX1 Digital Volume", 81);
			snd_soc_limit_volume(card, "SpkrLeft PA Volume", 17);
			snd_soc_limit_volume(card, "SpkrRight PA Volume", 17);
		}

		break;
	case WSA_CODEC_DMA_TX_0: {
		struct snd_soc_dai *codec_dai;
		int i;

		for_each_rtd_codec_dais(rtd, i, codec_dai) {
			if (strcmp(codec_dai->component->driver->name, "soundwire"))
				continue;

			codec_dai->driver->capture.rates |= SNDRV_PCM_RATE_8000;
			codec_dai->driver->capture.formats |= SNDRV_PCM_FMTBIT_S32_LE;
		}

		break;
	}
	case DISPLAY_PORT_RX_0:
		/* DISPLAY_PORT dai ids are not contiguous */
		dp_pcm_id = 0;
		break;
	case DISPLAY_PORT_RX_1 ... DISPLAY_PORT_RX_7:
		dp_pcm_id = cpu_dai->id - DISPLAY_PORT_RX_1 + 1;
		break;
	default:
		break;
	}

	cfg = audioreach_get_dai_config(data->snd_soc_common_priv, cpu_dai->id);
	if (cfg && cfg->jack_type == SND_JACK_AVOUT) {
		if (cfg->dp_jack_id >= ARRAY_SIZE(data->dp_jack))
			return -EINVAL;

		dp_pcm_id = cfg->dp_jack_id;
	}

	if (dp_pcm_id >= 0)
		return qcs6490_snd_dp_jack_setup(rtd, &data->dp_jack[dp_pcm_id], dp_pcm_id);

	if (cfg && cfg->jack_type == SND_JACK_HEADSET) {
		unsigned int fmt = data->snd_soc_common_priv->codec_dai_fmt;

		/* Enable the codec clock inputs before the initial jack read. */
		if (fmt) {
			ret = snd_soc_dai_set_fmt(snd_soc_rtd_to_codec(rtd, 0), fmt);
			if (ret)
				return ret;
		}

		return qcs6490_snd_headset_jack_setup(rtd, true);
	}

	if (data->snd_soc_common_priv->wcd_jack)
		return qcs6490_snd_headset_jack_setup(rtd, false);

	return 0;
}

static void qcs6490_snd_exit(struct snd_soc_pcm_runtime *rtd)
{
	struct qcs6490_snd_data *data = snd_soc_card_get_drvdata(rtd->card);
	struct snd_soc_dai *cpu_dai = snd_soc_rtd_to_cpu(rtd, 0);
	const struct audioreach_dai_config *cfg;
	struct snd_soc_dai *codec_dai;
	enum snd_jack_types jack_type;
	int i;

	switch (cpu_dai->id) {
	case DISPLAY_PORT_RX_0:
	case DISPLAY_PORT_RX_1 ... DISPLAY_PORT_RX_7:
		jack_type = SND_JACK_AVOUT;
		break;
	default:
		cfg = audioreach_get_dai_config(data->snd_soc_common_priv, cpu_dai->id);
		jack_type = cfg ? cfg->jack_type : 0;
		break;
	}

	/*
	 * Display codecs can report plug state before the next link->init.
	 * Detach their jacks and explicitly configured headset jacks only.
	 * SDCA headset codecs may have already released their jack state.
	 */
	if (jack_type == SND_JACK_AVOUT || jack_type == SND_JACK_HEADSET) {
		for_each_rtd_codec_dais(rtd, i, codec_dai)
			snd_soc_component_set_jack(codec_dai->component, NULL, NULL);
		if (jack_type == SND_JACK_AVOUT)
			return;
	}

	/*
	 * The snd_jack behind data->jack belongs to the snd_card, which is
	 * freed when the card is unbound (e.g. on an ADSP audio PD restart).
	 * Clear jack_setup so that the next bind creates a new jack instead
	 * of handing the freed one to the codecs.
	 */
	data->jack_setup = false;
}

static int nord_snd_init(struct snd_soc_pcm_runtime *rtd)
{
	struct snd_soc_dai *codec_dai = snd_soc_rtd_to_codec(rtd, 0);
	struct snd_soc_dai *cpu_dai = snd_soc_rtd_to_cpu(rtd, 0);
	int ret;

	switch (cpu_dai->id) {
	case AIF_TDM_TX_8:
		/*
		 * adau1979 PLL clocked from LRCLK, no external MCLK. Selecting
		 * the source also installs the PLL rate constraint, which the
		 * codec applies from its startup() callback, so it has to be
		 * in place before the first stream is opened. The frequency is
		 * unused for an LRCLK-sourced PLL.
		 */
		ret = snd_soc_component_set_sysclk(codec_dai->component,
						   ADAU1977_SYSCLK,
						   ADAU1977_SYSCLK_SRC_LRCLK,
						   48000, SND_SOC_CLOCK_IN);
		if (ret && ret != -EOPNOTSUPP)
			return ret;
		break;
	default:
		break;
	}

	return 0;
}

/*
 * TDM slot description of a dai-link, parsed from the standard
 * dai-tdm-slot-* properties of its cpu and codec child nodes.
 */
struct nord_tdm_slot_cfg {
	unsigned int tx_mask;
	unsigned int rx_mask;
	unsigned int slots;
	unsigned int slot_width;
};

/*
 * The dai-link names are rewritten by audioreach_get_link_name(), so match the
 * DT node on the cpu sound-dai phandle and its port id instead of on the name.
 */
static struct device_node *nord_get_link_node(struct snd_soc_pcm_runtime *rtd)
{
	struct snd_soc_dai *cpu_dai = snd_soc_rtd_to_cpu(rtd, 0);
	struct snd_soc_card *card = rtd->card;
	struct of_phandle_args args;
	struct device_node *np;
	int ret;

	if (!card->dev || !card->dev->of_node)
		return NULL;

	for_each_available_child_of_node(card->dev->of_node, np) {
		struct device_node *cpu_np = of_get_child_by_name(np, "cpu");

		if (!cpu_np)
			continue;

		ret = of_parse_phandle_with_args(cpu_np, "sound-dai",
						 "#sound-dai-cells", 0, &args);
		of_node_put(cpu_np);
		if (ret)
			continue;

		if (args.np == rtd->dai_link->cpus[0].of_node &&
		    args.args_count == 1 && args.args[0] == cpu_dai->id) {
			of_node_put(args.np);
			/* Reference to np is handed over to the caller */
			return np;
		}

		of_node_put(args.np);
	}

	return NULL;
}

static int nord_parse_tdm_slot(struct device_node *np,
			       struct nord_tdm_slot_cfg *cfg)
{
	memset(cfg, 0, sizeof(*cfg));

	return snd_soc_of_parse_tdm_slot(np, &cfg->tx_mask, &cfg->rx_mask,
					 &cfg->slots, &cfg->slot_width);
}

static int nord_normalize_tdm_slots(struct nord_tdm_slot_cfg *cpu_cfg,
				    struct nord_tdm_slot_cfg *codec_cfg)
{
	unsigned int slots;
	unsigned int slot_width;

	if (cpu_cfg->slots && codec_cfg->slots && cpu_cfg->slots != codec_cfg->slots)
		return -EINVAL;

	if (cpu_cfg->slot_width && codec_cfg->slot_width &&
	    cpu_cfg->slot_width != codec_cfg->slot_width)
		return -EINVAL;

	slots = cpu_cfg->slots ?: codec_cfg->slots;
	if (!slots)
		return 0;

	slot_width = cpu_cfg->slot_width ?: codec_cfg->slot_width;
	if (!slot_width)
		return -EINVAL;

	cpu_cfg->slots = slots;
	codec_cfg->slots = slots;
	cpu_cfg->slot_width = slot_width;
	codec_cfg->slot_width = slot_width;

	return 0;
}

/*
 * Returns -ENOENT when the dai-link carries no TDM slot description at all,
 * so callers can keep their legacy behaviour for such links.
 */
static int nord_get_dai_tdm_slots(struct snd_soc_pcm_runtime *rtd,
				  struct nord_tdm_slot_cfg *cpu_cfg,
				  struct nord_tdm_slot_cfg *codec_cfg)
{
	struct device_node *link_np, *cpu_np, *codec_np;
	int ret;

	link_np = nord_get_link_node(rtd);
	if (!link_np)
		return -ENOENT;

	cpu_np = of_get_child_by_name(link_np, "cpu");
	codec_np = of_get_child_by_name(link_np, "codec");
	if (!cpu_np || !codec_np) {
		ret = -ENOENT;
		goto out;
	}

	ret = nord_parse_tdm_slot(cpu_np, cpu_cfg);
	if (ret)
		goto out;

	ret = nord_parse_tdm_slot(codec_np, codec_cfg);
	if (ret)
		goto out;

	ret = nord_normalize_tdm_slots(cpu_cfg, codec_cfg);
out:
	of_node_put(codec_np);
	of_node_put(cpu_np);
	of_node_put(link_np);

	return ret;
}

static int nord_apply_dai_tdm_slots_cfg(struct snd_soc_pcm_runtime *rtd,
					const struct nord_tdm_slot_cfg *cpu_cfg,
					const struct nord_tdm_slot_cfg *codec_cfg)
{
	struct snd_soc_dai *cpu_dai = snd_soc_rtd_to_cpu(rtd, 0);
	struct snd_soc_dai *codec_dai;
	int ret;
	int i;

	if (!cpu_cfg->slots)
		return 0;

	/*
	 * The AudioReach backend DAIs are dummies that keep no TDM state, so
	 * a missing .set_tdm_slot on the cpu side is not an error here.
	 */
	ret = snd_soc_dai_set_tdm_slot(cpu_dai, cpu_cfg->tx_mask, cpu_cfg->rx_mask,
				       cpu_cfg->slots, cpu_cfg->slot_width);
	if (ret && ret != -ENOTSUPP && ret != -EOPNOTSUPP)
		return ret;

	for_each_rtd_codec_dais(rtd, i, codec_dai) {
		ret = snd_soc_dai_set_tdm_slot(codec_dai,
					       codec_cfg->tx_mask,
					       codec_cfg->rx_mask,
					       codec_cfg->slots,
					       codec_cfg->slot_width);
		if (ret && ret != -ENOTSUPP && ret != -EOPNOTSUPP)
			return ret;
	}

	return 0;
}

/*
 * NORD runs an eight slot, 32 bit wide TDM frame on QAIF AUD RX/TX 8 with only
 * some of the slots carrying audio, so neither the bit clock nor the codec side
 * slot map follows from the channel count the way the generic TDM path assumes.
 * Take the frame geometry from the dai-link instead.
 */
static int nord_hw_params(struct snd_pcm_substream *substream,
			  struct snd_pcm_hw_params *params)
{
	struct snd_soc_pcm_runtime *rtd = snd_soc_substream_to_rtd(substream);
	struct qcs6490_snd_data *data = snd_soc_card_get_drvdata(rtd->card);
	struct snd_soc_dai *cpu_dai = snd_soc_rtd_to_cpu(rtd, 0);
	struct nord_tdm_slot_cfg cpu_cfg;
	struct nord_tdm_slot_cfg codec_cfg;
	struct snd_soc_dai *codec_dai;
	unsigned int slots;
	unsigned int slot_width;
	int bclk_freq;
	int ret;
	int i;

	ret = nord_get_dai_tdm_slots(rtd, &cpu_cfg, &codec_cfg);
	if (ret == -ENOENT) {
		memset(&cpu_cfg, 0, sizeof(cpu_cfg));
		memset(&codec_cfg, 0, sizeof(codec_cfg));
	} else if (ret) {
		return ret;
	}

	/*
	 * The bit clock has to carry the whole frame, not just the active
	 * slots, otherwise the interface runs at a fraction of the rate the
	 * DSP and the codec expect. Keep the channel derived geometry for a
	 * link that describes no slots.
	 */
	slots = cpu_cfg.slots ?: params_channels(params);
	slot_width = cpu_cfg.slot_width ?: 32;

	if (!slots || slots > 16)
		return -EINVAL;

	ret = snd_soc_dai_set_fmt(cpu_dai, SND_SOC_DAIFMT_BP_FP);
	if (ret && ret != -ENOTSUPP && ret != -EOPNOTSUPP)
		return ret;

	if (data->snd_soc_common_priv->codec_dai_fmt) {
		for_each_rtd_codec_dais(rtd, i, codec_dai) {
			ret = snd_soc_dai_set_fmt(codec_dai,
						  data->snd_soc_common_priv->codec_dai_fmt);
			if (ret && ret != -EOPNOTSUPP)
				return ret;
		}
	}

	ret = nord_apply_dai_tdm_slots_cfg(rtd, &cpu_cfg, &codec_cfg);
	if (ret)
		return ret;

	bclk_freq = snd_soc_tdm_params_to_bclk(params, slot_width, slots, 1);
	if (bclk_freq <= 0)
		return -EINVAL;

	if (data->snd_soc_common_priv->mi2s_bclk_enable) {
		ret = snd_soc_dai_set_sysclk(cpu_dai, LPAIF_MI2S_BCLK,
					     bclk_freq, SND_SOC_CLOCK_IN);
		if (ret)
			return ret;
	}

	if (data->snd_soc_common_priv->codec_sysclk_set) {
		for_each_rtd_codec_dais(rtd, i, codec_dai) {
			ret = snd_soc_dai_set_sysclk(codec_dai, 0, bclk_freq,
						     SND_SOC_CLOCK_IN);
			if (ret)
				return ret;
		}
	}

	return 0;
}

static int qcs6490_tdm_hw_params(struct snd_pcm_substream *substream,
				 struct snd_pcm_hw_params *params)
{
	struct snd_soc_pcm_runtime *rtd = snd_soc_substream_to_rtd(substream);
	struct qcs6490_snd_data *data = snd_soc_card_get_drvdata(rtd->card);
	struct snd_soc_dai *cpu_dai = snd_soc_rtd_to_cpu(rtd, 0);
	struct snd_soc_dai *codec_dai;
	unsigned int slots = params_channels(params);
	unsigned int slot_width = 32;
	unsigned int bclk_freq;
	int ret;
	int i;

	/*
	 * A board that needs more than this generic setup supplies its own
	 * callback and takes the whole TDM configuration over from here.
	 */
	if (data->snd_soc_common_priv->snd_hw_params)
		return data->snd_soc_common_priv->snd_hw_params(substream, params);

	if (!slots || slots > 16)
		return -EINVAL;

	if (data->snd_soc_common_priv->codec_dai_fmt) {
		for_each_rtd_codec_dais(rtd, i, codec_dai) {
			ret = snd_soc_dai_set_fmt(codec_dai,
						  data->snd_soc_common_priv->codec_dai_fmt);
			if (ret && ret != -EOPNOTSUPP)
				return ret;
		}
	}

	bclk_freq = snd_soc_tdm_params_to_bclk(params, slot_width, slots, 1);
	if (!bclk_freq)
		return -EINVAL;

	if (data->snd_soc_common_priv->mi2s_bclk_enable) {
		ret = snd_soc_dai_set_sysclk(cpu_dai, LPAIF_MI2S_BCLK,
					     bclk_freq, SND_SOC_CLOCK_IN);
		if (ret)
			return ret;
	}

	if (data->snd_soc_common_priv->codec_sysclk_set) {
		for_each_rtd_codec_dais(rtd, i, codec_dai) {
			ret = snd_soc_dai_set_sysclk(codec_dai, 0, bclk_freq,
						     SND_SOC_CLOCK_IN);
			if (ret)
				return ret;
		}
	}

	return 0;
}

static int qcs6490_be_hw_params_fixup(struct snd_soc_pcm_runtime *rtd,
					struct snd_pcm_hw_params *params)
{
	struct qcs6490_snd_data *data = snd_soc_card_get_drvdata(rtd->card);
	struct snd_soc_dai *cpu_dai = snd_soc_rtd_to_cpu(rtd, 0);
	struct snd_interval *rate = hw_param_interval(params,
						SNDRV_PCM_HW_PARAM_RATE);
	struct snd_interval *channels = hw_param_interval(params,
						SNDRV_PCM_HW_PARAM_CHANNELS);

	rate->min = rate->max = 48000;

	switch (cpu_dai->id) {
	case WSA_CODEC_DMA_TX_0:
		rate->min = rate->max = 8000;
		break;
	case PRIMARY_TDM_RX_0 ... QUINARY_TDM_TX_7:
	case AIF_TDM_RX_0 ... AIF_TDM_TX_12: {
		struct nord_tdm_slot_cfg cpu_cfg, codec_cfg;
		unsigned int mask;
		int ret;

		/*
		 * Only a board that configures TDM from the dai-link slot
		 * description, that is one with its own hw_params callback,
		 * gets the channel count derived from it.
		 */
		if (!data->snd_soc_common_priv->snd_hw_params)
			break;

		ret = nord_get_dai_tdm_slots(rtd, &cpu_cfg, &codec_cfg);
		if (ret == -ENOENT)
			break;
		if (ret)
			return ret;

		/* Same slot mask selection as q6tdm_set_tdm_slot() */
		mask = (cpu_dai->id & 0x1) ? cpu_cfg.tx_mask : cpu_cfg.rx_mask;
		if (mask) {
			channels->min = hweight32(mask);
			channels->max = channels->min;
		}
		break;
	}
	case TX_CODEC_DMA_TX_0:
	case TX_CODEC_DMA_TX_1:
	case TX_CODEC_DMA_TX_2:
	case TX_CODEC_DMA_TX_3:
		channels->min = 1;
		break;
	default:
		break;
	}

	return 0;
}

static int qcs6490_snd_hw_params(struct snd_pcm_substream *substream,
				 struct snd_pcm_hw_params *params)
{
	struct snd_soc_pcm_runtime *rtd = snd_soc_substream_to_rtd(substream);
	struct snd_soc_dai *codec_dai = snd_soc_rtd_to_codec(rtd, 0);
	struct snd_soc_dai *cpu_dai = snd_soc_rtd_to_cpu(rtd, 0);
	struct qcs6490_snd_data *pdata = snd_soc_card_get_drvdata(rtd->card);
	const struct snd_soc_common *common = pdata->snd_soc_common_priv;
	const struct audioreach_dai_config *cfg;
	unsigned int slots, codec_sysclk;
	int mclk_freq = qcs6490_get_mclk_freq(params);
	int bclk_freq = qcs6490_get_bclk_freq(params);
	int ret = 0;

	switch (cpu_dai->id) {
	case PRIMARY_MI2S_RX ... QUATERNARY_MI2S_TX:
	case QUINARY_MI2S_RX ... QUINARY_MI2S_TX:
	case LPI_MI2S_RX_0 ... LPI_MI2S_TX_4:
	case AIF_MI2S_RX_0 ... AIF_MI2S_TX_12:
		ret = snd_soc_dai_set_fmt(cpu_dai, SND_SOC_DAIFMT_BP_FP);
		if (ret && ret != -ENOTSUPP)
			return ret;

		if (common->codec_dai_fmt) {
			ret = snd_soc_dai_set_fmt(codec_dai, common->codec_dai_fmt);
			if (ret && ret != -ENOTSUPP)
				return ret;
		}

		if (common->mi2s_mclk_enable) {
			ret = snd_soc_dai_set_sysclk(cpu_dai,
						     LPAIF_MI2S_MCLK, mclk_freq,
						     SND_SOC_CLOCK_OUT);
			if (ret)
				return ret;
		}

		cfg = audioreach_get_dai_config(common, cpu_dai->id);
		slots = cfg ? cfg->slots : 0;
		if (slots || common->mi2s_bclk_enable) {
			if (slots)
				bclk_freq = snd_soc_tdm_params_to_bclk(params, 0, slots, 1);
			if (bclk_freq < 0)
				return bclk_freq;

			ret = snd_soc_dai_set_sysclk(cpu_dai,
						     LPAIF_MI2S_BCLK, bclk_freq,
						     SND_SOC_CLOCK_OUT);
			if (ret)
				return ret;
		}

		codec_sysclk = cfg ? cfg->codec_sysclk : 0;
		if (codec_sysclk || common->codec_sysclk_set) {
			if (codec_sysclk)
				mclk_freq = codec_sysclk;

			ret = snd_soc_dai_set_sysclk(codec_dai,
						     0, mclk_freq,
						     SND_SOC_CLOCK_IN);
			if (ret && ret != -ENOTSUPP)
				return ret;
		}
		break;
	case PRIMARY_TDM_RX_0 ... QUINARY_TDM_TX_7:
	case AIF_TDM_RX_0 ... AIF_TDM_TX_12:
		return qcs6490_tdm_hw_params(substream, params);
	default:
		break;
	}

	return qcs6490_snd_sdw_hw_params(substream, params, &pdata->sruntime[cpu_dai->id]);
}

static int qcs6490_snd_prepare(struct snd_pcm_substream *substream)
{
	struct snd_soc_pcm_runtime *rtd = snd_soc_substream_to_rtd(substream);
	struct snd_soc_dai *cpu_dai = snd_soc_rtd_to_cpu(rtd, 0);
	struct qcs6490_snd_data *data = snd_soc_card_get_drvdata(rtd->card);
	struct sdw_stream_runtime *sruntime = data->sruntime[cpu_dai->id];

	return qcs6490_snd_sdw_prepare(substream, sruntime, &data->stream_prepared[cpu_dai->id]);
}

static int qcs6490_snd_hw_free(struct snd_pcm_substream *substream)
{
	struct snd_soc_pcm_runtime *rtd = snd_soc_substream_to_rtd(substream);
	struct qcs6490_snd_data *data = snd_soc_card_get_drvdata(rtd->card);
	struct snd_soc_dai *cpu_dai = snd_soc_rtd_to_cpu(rtd, 0);
	struct sdw_stream_runtime *sruntime = data->sruntime[cpu_dai->id];

	return qcs6490_snd_sdw_hw_free(substream, sruntime, &data->stream_prepared[cpu_dai->id]);
}

static const struct snd_soc_ops qcs6490_be_ops = {
	.startup = qcs6490_snd_sdw_startup,
	.shutdown = qcs6490_snd_shutdown,
	.hw_params = qcs6490_snd_hw_params,
	.hw_free = qcs6490_snd_hw_free,
	.prepare = qcs6490_snd_prepare,
};

static void qcs6490_add_be_ops(struct snd_soc_card *card)
{
	struct snd_soc_dai_link *link;
	int i;

	for_each_card_prelinks(card, i, link) {
		if (link->no_pcm == 1 || link->num_codecs > 0) {
			link->init = qcs6490_snd_init;
			link->exit = qcs6490_snd_exit;
			link->be_hw_params_fixup = qcs6490_be_hw_params_fixup;
			link->ops = &qcs6490_be_ops;
		}
	}
}

static struct snd_soc_common shikra_cqs_priv_data = {
	.driver_name = "shikra-cqs",
	.dapm_widgets = headset_dapm_widgets,
	.num_dapm_widgets = ARRAY_SIZE(headset_dapm_widgets),
	.qaif_interface = true,
	.mi2s_bclk_enable = true,
	.codec_sysclk_set = true,
};

static struct snd_soc_common shikra_iqs_priv_data = {
	.driver_name = "shikra-iqs",
	.dapm_widgets = shikra_iqs_dapm_widgets,
	.num_dapm_widgets = ARRAY_SIZE(shikra_iqs_dapm_widgets),
	.controls = shikra_iqs_controls,
	.num_controls = ARRAY_SIZE(shikra_iqs_controls),
	.qaif_interface = true,
	.codec_dai_fmt = SND_SOC_DAIFMT_CBP_CFP | SND_SOC_DAIFMT_NB_NF | SND_SOC_DAIFMT_I2S,
	.mi2s_bclk_enable = true,
	.codec_sysclk_set = true,
};

static int qcs6490_platform_probe(struct platform_device *pdev)
{
	struct snd_soc_card *card;
	struct qcs6490_snd_data *data;
	struct device *dev = &pdev->dev;
	int ret;

	card = devm_kzalloc(dev, sizeof(*card), GFP_KERNEL);
	if (!card)
		return -ENOMEM;
	/* Allocate the private data */
	data = devm_kzalloc(dev, sizeof(*data), GFP_KERNEL);
	if (!data)
		return -ENOMEM;

	data->snd_soc_common_priv = (struct snd_soc_common *)of_device_get_match_data(dev);
	if (!data->snd_soc_common_priv)
		return -ENODEV;

	card->owner = THIS_MODULE;
	card->dev = dev;
	dev_set_drvdata(dev, card);
	snd_soc_card_set_drvdata(card, data);
	card->dapm_widgets = data->snd_soc_common_priv->dapm_widgets;
	card->num_dapm_widgets = data->snd_soc_common_priv->num_dapm_widgets;
	card->dapm_routes = data->snd_soc_common_priv->dapm_routes;
	card->num_dapm_routes = data->snd_soc_common_priv->num_dapm_routes;
	card->controls = data->snd_soc_common_priv->controls;
	card->num_controls = data->snd_soc_common_priv->num_controls;

	ret = qcs6490_snd_parse_of(card);
	if (ret)
		return ret;

	card->driver_name = data->snd_soc_common_priv->driver_name;
	qcs6490_add_be_ops(card);
	ret = devm_snd_soc_register_card(dev, card);
	if (ret)
		return dev_err_probe(dev, ret, "sound card registration failed\n");

	return 0;
}

static struct snd_soc_common glymur_priv_data = {
	.driver_name = "glymur",
	.dapm_widgets = glymur_dapm_widgets,
	.num_dapm_widgets = ARRAY_SIZE(glymur_dapm_widgets),
	.dapm_routes = glymur_dapm_routes,
	.num_dapm_routes = ARRAY_SIZE(glymur_dapm_routes),
	.num_wsa_spkr = 4,
	.wcd_jack = true,
};

static struct snd_soc_common kaanapali_priv_data = {
	.driver_name = "kaanapali",
	.dapm_widgets = qcs6490_dapm_widgets,
	.num_dapm_widgets = ARRAY_SIZE(qcs6490_dapm_widgets),
	.dapm_routes = qcs6490_dapm_routes,
	.num_dapm_routes = ARRAY_SIZE(qcs6490_dapm_routes),
	.num_wsa_spkr = 2,
	.wcd_jack = true,
};

static const struct snd_soc_common nord_priv_data = {
	.driver_name = "nord",
	.snd_hw_params = nord_hw_params,
	.mi2s_bclk_enable = true,
	.codec_dai_fmt = SND_SOC_DAIFMT_CBC_CFC |
			 SND_SOC_DAIFMT_NB_NF |
			 SND_SOC_DAIFMT_DSP_A,
	.qaif_interface = true,
	.snd_init = nord_snd_init,
};

static struct snd_soc_common qcs9100_priv_data = {
	.driver_name = "sa8775p",
	.dapm_widgets = sa8775p_dapm_widgets,
	.num_dapm_widgets = ARRAY_SIZE(sa8775p_dapm_widgets),
};

static struct snd_soc_common qcs615_priv_data = {
	.driver_name = "qcs615",
	.dapm_widgets = sa8775p_dapm_widgets,
	.num_dapm_widgets = ARRAY_SIZE(sa8775p_dapm_widgets),
};

static struct snd_soc_common qcm6490_priv_data = {
	.driver_name = "qcm6490",
	.dapm_widgets = qcs6490_dapm_widgets,
	.num_dapm_widgets = ARRAY_SIZE(qcs6490_dapm_widgets),
	.dapm_routes = qcs6490_dapm_routes,
	.num_dapm_routes = ARRAY_SIZE(qcs6490_dapm_routes),
	.num_wsa_spkr = 2,
	.wcd_jack = true,
};

static struct snd_soc_common qcs6490_priv_data = {
	.driver_name = "qcs6490",
	.dapm_widgets = qcs6490_dapm_widgets,
	.num_dapm_widgets = ARRAY_SIZE(qcs6490_dapm_widgets),
	.dapm_routes = qcs6490_dapm_routes,
	.num_dapm_routes = ARRAY_SIZE(qcs6490_dapm_routes),
	.num_wsa_spkr = 2,
	.wcd_jack = true,
};

static const struct audioreach_dai_config rubikpi3_dai_configs[] = {
	{
		.id = PRIMARY_MI2S_RX,
		.codec_sysclk = 19200000,
		.slots = 2,
		.jack_type = SND_JACK_HEADSET,
	}, {
		.id = PRIMARY_MI2S_TX,
		.codec_sysclk = 19200000,
		/* The ES8316 uses both I2S slots even for mono capture. */
		.slots = 2,
	}, {
		.id = QUATERNARY_MI2S_RX,
		.backend_id = LPI_MI2S_RX_0,
		.jack_type = SND_JACK_AVOUT,
		.dp_jack_id = 1,
	},
};

static const struct snd_soc_common rubikpi3_priv_data = {
	.driver_name = "qcs6490",
	.dai_configs = rubikpi3_dai_configs,
	.num_dai_configs = ARRAY_SIZE(rubikpi3_dai_configs),
	.dapm_widgets = headset_dapm_widgets,
	.num_dapm_widgets = ARRAY_SIZE(headset_dapm_widgets),
	.codec_dai_fmt = SND_SOC_DAIFMT_I2S | SND_SOC_DAIFMT_NB_NF |
			 SND_SOC_DAIFMT_CBC_CFC,
};

static struct snd_soc_common qcs8275_priv_data = {
	.driver_name = "qcs8300",
	.dapm_widgets = max98090_dapm_widgets,
	.num_dapm_widgets = ARRAY_SIZE(max98090_dapm_widgets),
	.controls = max98090_controls,
	.num_controls = ARRAY_SIZE(max98090_controls),
	.codec_sysclk_set = true,
	.codec_dai_fmt = SND_SOC_DAIFMT_NB_NF | SND_SOC_DAIFMT_I2S | SND_SOC_DAIFMT_BC_FC,
};

static struct snd_soc_common sc8280xp_priv_data = {
	.driver_name = "sc8280xp",
	.dapm_widgets = qcs6490_dapm_widgets,
	.num_dapm_widgets = ARRAY_SIZE(qcs6490_dapm_widgets),
	.dapm_routes = qcs6490_dapm_routes,
	.num_dapm_routes = ARRAY_SIZE(qcs6490_dapm_routes),
	.num_wsa_spkr = 2,
	.wcd_jack = true,
};

static struct snd_soc_common sm8450_priv_data = {
	.driver_name = "sm8450",
	.dapm_widgets = qcs6490_dapm_widgets,
	.num_dapm_widgets = ARRAY_SIZE(qcs6490_dapm_widgets),
	.dapm_routes = qcs6490_dapm_routes,
	.num_dapm_routes = ARRAY_SIZE(qcs6490_dapm_routes),
	.num_wsa_spkr = 2,
	.wcd_jack = true,
};

static struct snd_soc_common sm8550_priv_data = {
	.driver_name = "sm8550",
	.dapm_widgets = qcs6490_dapm_widgets,
	.num_dapm_widgets = ARRAY_SIZE(qcs6490_dapm_widgets),
	.dapm_routes = qcs6490_dapm_routes,
	.num_dapm_routes = ARRAY_SIZE(qcs6490_dapm_routes),
	.num_wsa_spkr = 2,
	.wcd_jack = true,
};

static struct snd_soc_common sm8650_priv_data = {
	.driver_name = "sm8650",
	.dapm_widgets = qcs6490_dapm_widgets,
	.num_dapm_widgets = ARRAY_SIZE(qcs6490_dapm_widgets),
	.dapm_routes = qcs6490_dapm_routes,
	.num_dapm_routes = ARRAY_SIZE(qcs6490_dapm_routes),
	.num_wsa_spkr = 2,
	.wcd_jack = true,
};

static struct snd_soc_common sm8750_priv_data = {
	.driver_name = "sm8750",
	.dapm_widgets = qcs6490_dapm_widgets,
	.num_dapm_widgets = ARRAY_SIZE(qcs6490_dapm_widgets),
	.dapm_routes = qcs6490_dapm_routes,
	.num_dapm_routes = ARRAY_SIZE(qcs6490_dapm_routes),
	.num_wsa_spkr = 2,
	.wcd_jack = true,
};

static struct snd_soc_common x1e80100_priv_data = {
	.driver_name = "x1e80100",
	.dapm_widgets = glymur_dapm_widgets,
	.num_dapm_widgets = ARRAY_SIZE(glymur_dapm_widgets),
	.dapm_routes = glymur_dapm_routes,
	.num_dapm_routes = ARRAY_SIZE(glymur_dapm_routes),
	.num_wsa_spkr = 4,
	.wcd_jack = true,
};

static const struct snd_soc_common hawi_priv_data = {
	.driver_name = "hawi",
	.dapm_widgets = sa8775p_dapm_widgets,
	.num_dapm_widgets = ARRAY_SIZE(sa8775p_dapm_widgets),
	.codec_sysclk_set = true,
	.mi2s_bclk_enable = true,
	.wcd_jack = true,
	.qaif_interface = true,
	.qaif_va_link = true,
};

static const struct snd_soc_common maili_priv_data = {
	.driver_name = "maili",
	.dapm_widgets = sa8775p_dapm_widgets,
	.num_dapm_widgets = ARRAY_SIZE(sa8775p_dapm_widgets),
	.codec_sysclk_set = true,
	.mi2s_bclk_enable = true,
	.wcd_jack = true,
	.qaif_interface = true,
	.qaif_va_link = true,
};

static const struct snd_soc_common talos_lyra_priv_data = {
	.driver_name = "qcs615",
	.dapm_widgets = talos_lyra_dapm_widgets,
	.num_dapm_widgets = ARRAY_SIZE(talos_lyra_dapm_widgets),
	.dapm_routes = talos_lyra_dapm_routes,
	.num_dapm_routes = ARRAY_SIZE(talos_lyra_dapm_routes),
	.controls = talos_lyra_max98090_controls,
	.num_controls = ARRAY_SIZE(talos_lyra_max98090_controls),
	.codec_dai_fmt = SND_SOC_DAIFMT_NB_NF | SND_SOC_DAIFMT_I2S | SND_SOC_DAIFMT_BC_FC,
	.codec_sysclk_set = true,
};

static const struct of_device_id snd_qcs6490_dt_match[] = {
	{.compatible = "qcom,glymur-sndcard", .data = &glymur_priv_data},
	{.compatible = "qcom,hawi-sndcard", .data = &hawi_priv_data},
	{.compatible = "qcom,kaanapali-sndcard", .data = &kaanapali_priv_data},
	{.compatible = "qcom,maili-sndcard", .data = &maili_priv_data},
	{.compatible = "qcom,nord-sndcard", .data = &nord_priv_data},
	{.compatible = "qcom,qcm6490-idp-sndcard", .data = &qcm6490_priv_data},
	{.compatible = "qcom,qcs615-sndcard", .data = &qcs615_priv_data},
	{.compatible = "qcom,qcs6490-rb3gen2-sndcard", .data = &qcs6490_priv_data},
	{.compatible = "thundercomm,qcs6490-rubikpi3-sndcard", .data = &rubikpi3_priv_data},
	{.compatible = "qcom,qcs8275-sndcard", .data = &qcs8275_priv_data},
	{.compatible = "qcom,qcs9075-sndcard", .data = &qcs9100_priv_data},
	{.compatible = "qcom,qcs9100-sndcard", .data = &qcs9100_priv_data},
	{.compatible = "qcom,sc8280xp-sndcard", .data = &sc8280xp_priv_data},
	{.compatible = "qcom,sm8450-sndcard", .data = &sm8450_priv_data},
	{.compatible = "qcom,sm8550-sndcard", .data = &sm8550_priv_data},
	{.compatible = "qcom,sm8650-sndcard", .data = &sm8650_priv_data},
	{.compatible = "qcom,sm8750-sndcard", .data = &sm8750_priv_data},
	{.compatible = "qcom,x1e80100-sndcard", .data = &x1e80100_priv_data},
	{.compatible = "qcom,shikra-cqs-sndcard", .data = &shikra_cqs_priv_data},
	{.compatible = "qcom,shikra-iqs-sndcard", .data = &shikra_iqs_priv_data},
	{.compatible = "qcom,talos-lyra-sndcard", .data = &talos_lyra_priv_data},
	{}
};

MODULE_DEVICE_TABLE(of, snd_qcs6490_dt_match);

static struct platform_driver snd_qcs6490_driver = {
	.probe  = qcs6490_platform_probe,
	.driver = {
		.name = "snd-qcs6490",
		.of_match_table = snd_qcs6490_dt_match,
	},
};
int snd_qcs6490_init(void)
{
	    return platform_driver_register(&snd_qcs6490_driver);
}

void snd_qcs6490_exit(void)
{
	    platform_driver_unregister(&snd_qcs6490_driver);
}
static int __init audio_reach_driver_init(void)
{
    int ret;

    ret = q6apm_audio_mem_init();
    if (ret)
        return ret;

    ret = q6apm_audio_pkt_init();
    if (ret)
        goto err_mem;

    ret = q6apm_lpass_dummy_dais_init();
    if (ret)
        goto err_pkt;

    ret = q6prm_audioreach_init();
    if (ret)
        goto err_dais;

    ret = q6prm_audioreach_clock_init();
    if (ret)
        goto err_audioreach;

    ret = snd_qcs6490_init();
    if (ret)
        goto err_clock;

    return 0;

err_clock:
    q6prm_audioreach_clock_exit();
err_audioreach:
    q6prm_audioreach_exit();
err_dais:
    q6apm_lpass_dummy_dais_exit();
err_pkt:
    q6apm_audio_pkt_exit();
err_mem:
    q6apm_audio_mem_exit();
    return ret;
}

static void __exit audio_reach_driver_exit(void)
{
    snd_qcs6490_exit();
    q6prm_audioreach_clock_exit();
    q6prm_audioreach_exit();
    q6apm_lpass_dummy_dais_exit();
    q6apm_audio_pkt_exit();
    q6apm_audio_mem_exit();
}

module_init(audio_reach_driver_init);
module_exit(audio_reach_driver_exit);


//module_platform_driver(snd_qcs6490_driver);
MODULE_DESCRIPTION("QCS6490 ASoC Machine Driver");
MODULE_LICENSE("GPL");
