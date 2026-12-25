// SPDX-License-Identifier: GPL-2.0
// Copyright (c) 2020, Linaro Limited
// Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.

#include <dt-bindings/soc/qcom,gpr.h>
#include <linux/platform_device.h>
#include <linux/delay.h>
#include <linux/jiffies.h>
#include <linux/kernel.h>
#include <linux/list.h>
#include <linux/module.h>
#include <linux/of.h>
#include <linux/of_platform.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/refcount.h>
#include <linux/device.h>
#include <linux/skbuff.h>
#include <linux/cdev.h>
#include <linux/xarray.h>
#include <linux/fs.h>
#include <linux/uaccess.h>
#include <linux/termios.h>
#include <linux/soc/qcom/apr.h>
#include <linux/string.h>
#include <linux/wait.h>
#include <sound/soc.h>
#include <sound/soc-dapm.h>
#include <sound/pcm.h>
#include "q6apm_audio.h"
#include "q6prm_audioreach.h"
#include "ar_kcompat.h"

#define APM_MODULE_INSTANCE_ID			0x00000001
#define APM_CMD_CLOSE_ALL			0x01001013
#define APM_CMD_GET_SPF_STATE			0x01001021
#define APM_CMD_RSP_GET_SPF_STATE		0x02001007
#define APM_CMD_GLOBAL_SHARED_MEM_MAP_REGIONS	0x01001059
#define APM_CMD_SHARED_MEM_MAP_REGIONS          0x0100100C
#define APM_CMD_SHARED_SATELLITE_MEM_MAP_REGIONS	0x01001026
#define APM_CMD_REGISTER_MODULE_EVENTS		0x0100100E
#define APM_MEMORY_MAP_BIT_MASK_PHYS_ADDRESS	0x000001C1UL
#define APM_EVENT_MODULE_TO_CLIENT             0x03001000

/* Define Logging Macros */
static int audio_pkt_debug_mask;
enum {
		AUDIO_PKT_INFO = 1U << 0,
};

#define AUDIO_PKT_INFO(x, ...)							\
do {										\
	if (audio_pkt_debug_mask & AUDIO_PKT_INFO) {				\
		pr_info_ratelimited("[%s]: "x, __func__, ##__VA_ARGS__);	\
	}									\
} while (0)

#define AUDIO_PKT_ERR(x, ...)							\
{										\
	pr_err_ratelimited("[%s]: "x, __func__, ##__VA_ARGS__);			\
}

#define MODULE_NAME "audio-pkt"
#define MINOR_NUMBER_COUNT 1
#define AUDPKT_DRIVER_NAME "aud_pasthru_adsp"
#define AUDPKT_MODEM_DRIVER_NAME "aud_pasthru_modem"

struct q6apm_audio_pkt {
        struct device *dev;
	gpr_port_t *port;
        gpr_device_t *adev;
        /* For Graph OPEN/START/STOP/CLOSE operations */
        //wait_queue_head_t wait;
        struct gpr_ibasic_rsp_result_t result;

        uint32_t state;

	struct cdev cdev;
	struct mutex lock;
	spinlock_t queue_lock;
	struct sk_buff_head queue;
	wait_queue_head_t readq;
	dev_t audio_pkt_major;
	struct class *audio_pkt_class;

	struct mutex audpkt_port_lock;
	struct xarray audpkt_port_xa;
	struct list_head audpkt_event_routes;
};

struct audio_pkt_apm_cmd_shared_mem_map_regions_t {
	uint16_t mem_pool_id;
	uint16_t num_regions;
	uint32_t property_flag;

};

struct audio_pkt_apm_shared_map_region_payload_t {
	uint32_t shm_addr_lsw;
	uint32_t shm_addr_msw;
	uint32_t mem_size_bytes;
};

struct audio_pkt_apm_mem_map {
	struct audio_pkt_apm_cmd_shared_mem_map_regions_t mmap_header;
	struct audio_pkt_apm_shared_map_region_payload_t mmap_payload;
};

struct audio_gpr_pkt {
	struct gpr_hdr audpkt_hdr;
	struct audio_pkt_apm_mem_map audpkt_mem_map;
};

struct audio_gpr_pkt_glb_shm {
	struct gpr_hdr audpkt_hdr;
	struct {
		uint32_t shmem_id;
		uint16_t mem_pool_id;
		uint16_t num_regions;
		uint32_t property_flag;
	} mmap_header;
	struct audio_pkt_apm_shared_map_region_payload_t mmap_payload;
};

struct audio_satellite_gpr_pkt {
	struct gpr_hdr audpkt_hdr;
	struct {
		uint32_t master_mem_handle;
		uint32_t satellite_proc_domain_id;
		uint16_t mem_pool_id;
		uint16_t num_regions;
		uint32_t property_flag;
	} mmap_header;
	struct audio_pkt_apm_shared_map_region_payload_t mmap_payload;
};

typedef void (*audio_pkt_clnt_cb_fn)(void *buf, int len, void *priv);

struct audio_pkt_clnt_ch {
	int client_id;
	audio_pkt_clnt_cb_fn func;
};

struct gpr_port_map {
	u32 src_port;
	u32 dst_port;
};

struct apm_module_register_events {
	u32 module_instance_id;
	u32 event_id;
	u32 is_register;
	u32 error_code;
	u32 event_config_payload_size;
	u32 reserved;
} __packed;

struct apm_module_event {
	u32 event_id;
	u32 event_payload_size;
} __packed;

struct audpkt_event_route {
	struct list_head node;
	u32 module_instance_id;
	u32 event_id;
	u32 client_port;
};

#define dev_to_audpkt_dev(_dev) container_of(_dev, struct q6apm_audio_pkt, dev)
#define cdev_to_audpkt_dev(_cdev) container_of(_cdev, struct q6apm_audio_pkt, cdev)

static struct q6apm_audio_pkt *g_apm;

static int q6apm_send_audio_cmd_sync(struct device *dev, gpr_device_t *gdev,
			     struct gpr_ibasic_rsp_result_t *result, struct mutex *cmd_lock,
			     gpr_port_t *port, wait_queue_head_t *cmd_wait,
			     struct gpr_pkt *pkt, uint32_t rsp_opcode)
{

	struct gpr_hdr *hdr = &pkt->hdr;
	int rc, wait_time = 2;

	mutex_lock(cmd_lock);
	result->opcode = 0;
	result->status = 0;

	if (hdr->opcode == APM_CMD_CLOSE_ALL)
		wait_time = 20;

	if (port)
		rc = gpr_send_port_pkt(port, pkt);
	else if (gdev)
		rc = gpr_send_pkt(gdev, pkt);
	else
		rc = -EINVAL;

	if (rc < 0)
		goto err;

	if (rsp_opcode)
		rc = wait_event_timeout(*cmd_wait, (result->opcode == hdr->opcode) ||
					(result->opcode == rsp_opcode),	wait_time * HZ);
	else
		rc = wait_event_timeout(*cmd_wait, (result->opcode == hdr->opcode), wait_time * HZ);

	if (!rc) {
		dev_err(&g_apm->adev->dev, "CMD timeout for [%x] opcode\n", hdr->opcode);
		rc = -ETIMEDOUT;
	} else if (result->status > 0) {
		dev_err(&g_apm->adev->dev, "DSP returned error[%x] %x\n", hdr->opcode,
			result->status);
		rc = -EINVAL;
	} else {
		/* DSP successfully finished the command */
		rc = 0;
	}

err:
	mutex_unlock(cmd_lock);
	return rc;
}


static int q6apm_audio_send_cmd(struct q6apm_audio_pkt *apm, struct gpr_pkt *pkt, uint32_t rsp_opcode)
{
	gpr_device_t *gdev = apm->adev;

	return q6apm_send_audio_cmd_sync(&gdev->dev, gdev, &apm->result, &apm->lock,
					NULL, &apm->readq, pkt, rsp_opcode);
}

static void *__q6apm_audio_alloc_pkt(gpr_device_t *gdev, int payload_size,
				    uint32_t opcode, uint32_t token,
				    uint32_t src_port, uint32_t dest_port,
				    bool has_cmd_hdr)
{
	struct gpr_pkt *pkt;
	void *p;
	int pkt_size = GPR_HDR_SIZE + payload_size;

	if (has_cmd_hdr)
		pkt_size += APM_CMD_HDR_SIZE;

	p = kzalloc(pkt_size, GFP_KERNEL);
	if (!p)
		return ERR_PTR(-ENOMEM);

	pkt = p;
	pkt->hdr.version = GPR_PKT_VER;
	pkt->hdr.hdr_size = GPR_PKT_HEADER_WORD_SIZE;
	pkt->hdr.pkt_size = pkt_size;
	pkt->hdr.dest_port = dest_port;
	pkt->hdr.src_port = src_port;

	pkt->hdr.dest_domain = audioreach_gpr_dest_domain(gdev);
	pkt->hdr.src_domain = GPR_DOMAIN_ID_APPS;
	pkt->hdr.token = token;
	pkt->hdr.opcode = opcode;

	if (has_cmd_hdr) {
		struct apm_cmd_header *cmd_header;

		p = p + GPR_HDR_SIZE;
		cmd_header = p;
		cmd_header->payload_size = payload_size;
	}

	return pkt;
}

static void *q6apm_audio_alloc_apm_cmd_pkt(struct q6apm_audio_pkt *apm,
						   int pkt_size, uint32_t opcode,
						   uint32_t token)
{
	return __q6apm_audio_alloc_pkt(apm ? apm->adev : NULL, pkt_size,
				       opcode, token, GPR_APM_MODULE_IID,
				       APM_MODULE_INSTANCE_ID, true);
}

static int q6apm_audio_get_apm_state(struct q6apm_audio_pkt *apm)
{
	struct gpr_pkt *pkt;

	pkt = q6apm_audio_alloc_apm_cmd_pkt(apm, 0, APM_CMD_GET_SPF_STATE, 0);
	if (IS_ERR(pkt))
		return PTR_ERR(pkt);

	q6apm_audio_send_cmd(apm, pkt, APM_CMD_RSP_GET_SPF_STATE);

	kfree(pkt);

	return apm->state;
}

bool q6apm_audio_is_adsp_ready(void)
{
	if (g_apm)
		return q6apm_audio_get_apm_state(g_apm);

	return false;
}

static void q6apm_audio_close_all(void)
{
	struct gpr_pkt *pkt;

	pkt = q6apm_audio_alloc_apm_cmd_pkt(g_apm, 0, APM_CMD_CLOSE_ALL, 0);
	if (IS_ERR(pkt))
		return;

	q6apm_audio_send_cmd(g_apm, pkt, GPR_BASIC_RSP_RESULT);

	kfree(pkt);
}

static int audio_pkt_open(struct inode *inode, struct file *file)
{
	struct q6apm_audio_pkt *audpkt_dev = cdev_to_audpkt_dev(inode->i_cdev);
	struct device *dev = audpkt_dev->dev;

	get_device(dev);
	file->private_data = audpkt_dev;

	return 0;
}

static struct audpkt_event_route *
audpkt_find_event_route(struct q6apm_audio_pkt *audpkt_dev,
			u32 module_instance_id, u32 event_id)
{
	struct audpkt_event_route *route;

	list_for_each_entry(route, &audpkt_dev->audpkt_event_routes, node) {
		if (route->module_instance_id == module_instance_id &&
		    route->event_id == event_id)
			return route;
	}

	return NULL;
}

static void audpkt_remove_event_route_locked(struct q6apm_audio_pkt *audpkt_dev,
					     u32 module_instance_id,
					     u32 event_id)
{
	struct audpkt_event_route *route;

	route = audpkt_find_event_route(audpkt_dev, module_instance_id,
					event_id);
	if (!route)
		return;

	list_del(&route->node);
	kfree(route);
}

static int audpkt_update_event_route(struct q6apm_audio_pkt *audpkt_dev,
				     struct gpr_hdr *hdr, void *kbuf,
				     size_t count)
{
	struct apm_module_register_events *event;
	struct audpkt_event_route *route;
	struct apm_cmd_header *cmd_hdr;
	size_t hdr_size;
	u8 *payload;
	int ret = 0;

	if (hdr->opcode != APM_CMD_REGISTER_MODULE_EVENTS)
		return 0;

	hdr_size = hdr->hdr_size * 4;
	if (hdr_size < GPR_HDR_SIZE)
		return -EINVAL;

	if (count < hdr_size + APM_CMD_HDR_SIZE + sizeof(*event))
		return -EINVAL;

	cmd_hdr = (struct apm_cmd_header *)((u8 *)kbuf + hdr_size);
	if (cmd_hdr->payload_size < sizeof(*event))
		return -EINVAL;

	payload = (u8 *)kbuf + hdr_size + APM_CMD_HDR_SIZE;
	event = (struct apm_module_register_events *)payload;

	mutex_lock(&audpkt_dev->audpkt_port_lock);

	if (!event->is_register) {
		audpkt_remove_event_route_locked(audpkt_dev,
						 event->module_instance_id,
						 event->event_id);
		goto unlock;
	}

	route = audpkt_find_event_route(audpkt_dev,
					event->module_instance_id,
					event->event_id);
	if (route) {
		route->client_port = hdr->src_port;
		goto unlock;
	}

	route = kzalloc(sizeof(*route), GFP_KERNEL);
	if (!route) {
		ret = -ENOMEM;
		goto unlock;
	}

	route->module_instance_id = event->module_instance_id;
	route->event_id = event->event_id;
	route->client_port = hdr->src_port;

	list_add_tail(&route->node, &audpkt_dev->audpkt_event_routes);

unlock:
	mutex_unlock(&audpkt_dev->audpkt_port_lock);
	return ret;
}

static void audpkt_free_event_routes(struct q6apm_audio_pkt *audpkt_dev)
{
	struct audpkt_event_route *route, *tmp;

	mutex_lock(&audpkt_dev->audpkt_port_lock);
	list_for_each_entry_safe(route, tmp,
				 &audpkt_dev->audpkt_event_routes, node) {
		list_del(&route->node);
		kfree(route);
	}
	mutex_unlock(&audpkt_dev->audpkt_port_lock);
}

/**
 * audio_pkt_release() - release operation on audio_pkt device
 * inode:	Pointer to the inode structure.
 * file:	Pointer to the file structure.
 *
 * This function is used to release the audio pkt device when
 * userspace client do a close() system call. All input arguments are
 * validated by the virtual file system before calling this function.
 */
static int audio_pkt_release(struct inode *inode, struct file *file)
{
	struct q6apm_audio_pkt *audpkt_dev = file->private_data;
	struct device *dev = audpkt_dev->dev;
	struct sk_buff *skb;
	unsigned long flags;

	if (!audpkt_dev || !audpkt_dev->dev)
		return -EINVAL;

	spin_lock_irqsave(&audpkt_dev->queue_lock, flags);

	/* Discard all SKBs */
	while (!skb_queue_empty(&audpkt_dev->queue)) {
		skb = skb_dequeue(&audpkt_dev->queue);
		kfree_skb(skb);
	}
	wake_up_interruptible(&audpkt_dev->readq);
	spin_unlock_irqrestore(&audpkt_dev->queue_lock, flags);

	audpkt_free_event_routes(audpkt_dev);
	put_device(dev);
	file->private_data = NULL;
	q6apm_audio_close_all();
	msm_audio_mem_crash_handler();

	return 0;
}

/**
 * audio_pkt_read() - read() syscall for the audio_pkt device
 * file:	Pointer to the file structure.
 * buf:		Pointer to the userspace buffer.
 * count:	Number bytes to read from the file.
 * ppos:	Pointer to the position into the file.
 *
 * This function is used to Read the data from audio pkt device when
 * userspace client do a read() system call. All input arguments are
 * validated by the virtual file system before calling this function.
 */
static ssize_t audio_pkt_read(struct file *file, char __user *buf,
		       size_t count, loff_t *ppos)
{
	struct q6apm_audio_pkt *audpkt_dev = file->private_data;
	unsigned long flags;
	struct sk_buff *skb;
	int use;

	if (!audpkt_dev) {
		AUDIO_PKT_ERR("invalid device handle\n");
		return -EINVAL;
	}

	spin_lock_irqsave(&audpkt_dev->queue_lock, flags);
	/* Wait for data in the queue */
	if (skb_queue_empty(&audpkt_dev->queue)) {
		spin_unlock_irqrestore(&audpkt_dev->queue_lock, flags);

		if (file->f_flags & O_NONBLOCK)
			return -EAGAIN;

		/* Wait until we get data or the endpoint goes away */
		if (wait_event_interruptible(audpkt_dev->readq,
					!skb_queue_empty(&audpkt_dev->queue)))
			return -ERESTARTSYS;

		spin_lock_irqsave(&audpkt_dev->queue_lock, flags);
	}

	skb = skb_dequeue(&audpkt_dev->queue);
	spin_unlock_irqrestore(&audpkt_dev->queue_lock, flags);
	if (!skb)
		return -EFAULT;

	use = min_t(size_t, count, skb->len);
	if (copy_to_user(buf, skb->data, use))
		use = -EFAULT;
	kfree_skb(skb);

	return use;
}

/**
 * audpkt_chk_and_update_physical_addr - translate fd to physical address
 * in a GPR memory-map packet payload.
 *
 * All APM_CMD_*_MEM_MAP_REGIONS opcodes share the same
 * audio_pkt_apm_shared_map_region_payload_t layout at the end of their
 * packet body.  When the PHYS_ADDRESS flag is not set the shm_addr_lsw
 * field carries a DMA-BUF fd that must be resolved to a physical address
 * before forwarding to the DSP.
 */
static int audpkt_chk_and_update_physical_addr(
			struct audio_pkt_apm_shared_map_region_payload_t *payload,
			uint32_t property_flag)
{
	dma_addr_t paddr = 0;
	size_t pa_len = 0;
	int ret;

	if (property_flag & APM_MEMORY_MAP_BIT_MASK_PHYS_ADDRESS)
		return 0;

	/* TODO: move physical address mapping to use DMA-BUF heaps */
	ret = msm_audio_get_phy_addr((int)payload->shm_addr_lsw, &paddr, &pa_len);
	if (ret < 0) {
		AUDIO_PKT_ERR("%s Get phy. address failed, ret %d\n", __func__, ret);
		return ret;
	}

	AUDIO_PKT_INFO("%s physical address %pK", __func__, (void *)paddr);
	payload->shm_addr_lsw = (uint32_t)paddr;
	payload->shm_addr_msw = (uint64_t)paddr >> 32;
	return 0;
}

static int audpkt_update_mem_map_packet(struct gpr_hdr *audpkt_hdr, void *kbuf, size_t count)
{
	size_t pkt_size;
	struct audio_pkt_apm_shared_map_region_payload_t *payload;
	u32 property_flag;
	int ret;

	switch (audpkt_hdr->opcode) {
	case APM_CMD_SHARED_MEM_MAP_REGIONS: {
		struct audio_gpr_pkt *pkt = kbuf;

		pkt_size = sizeof(*pkt);
		payload = &pkt->audpkt_mem_map.mmap_payload;
		property_flag = pkt->audpkt_mem_map.mmap_header.property_flag;
		break;
	}
	case APM_CMD_GLOBAL_SHARED_MEM_MAP_REGIONS: {
		struct audio_gpr_pkt_glb_shm *pkt = kbuf;

		pkt_size = sizeof(*pkt);
		payload = &pkt->mmap_payload;
		property_flag = pkt->mmap_header.property_flag;
		break;
	}
	case APM_CMD_SHARED_SATELLITE_MEM_MAP_REGIONS: {
		struct audio_satellite_gpr_pkt *pkt = kbuf;

		pkt_size = sizeof(*pkt);
		payload = &pkt->mmap_payload;
		property_flag = pkt->mmap_header.property_flag;
		break;
	}
	default:
		return 0;
	}

	if (count < pkt_size) {
		AUDIO_PKT_ERR("Invalid count %zu\n", count);
		return -EINVAL;
	}

	ret = audpkt_chk_and_update_physical_addr(payload, property_flag);
	if (ret < 0)
		AUDIO_PKT_ERR("Update Physical Address Failed -%d\n", ret);

	return ret;
}

/**
 * audio_pkt_write() - write() syscall for the audio_pkt device
 * file:	Pointer to the file structure.
 * buf:		Pointer to the userspace buffer.
 * count:	Number bytes to read from the file.
 * ppos:	Pointer to the position into the file.
 *
 * This function is used to write the data to audio pkt device when
 * userspace client do a write() system call. All input arguments are
 * validated by the virtual file system before calling this function.
 */
static ssize_t audio_pkt_write(struct file *file, const char __user *buf,
			size_t count, loff_t *ppos)
{
	struct q6apm_audio_pkt *audpkt_dev = file->private_data;
	struct gpr_hdr *audpkt_hdr = NULL;
	void *kbuf;
	int ret;
	struct gpr_port_map *audpkt_port_map;

	if (!audpkt_dev)  {
		AUDIO_PKT_ERR("invalid device handle\n");
		return -EINVAL;
	}

	kbuf = memdup_user(buf, count);
	if (IS_ERR(kbuf))
		return PTR_ERR(kbuf);

	audpkt_hdr = (struct gpr_hdr *) kbuf;
	ret = audpkt_update_mem_map_packet(audpkt_hdr, kbuf, count);
	if (ret < 0)
		goto free_kbuf;

	ret = audpkt_update_event_route(audpkt_dev, audpkt_hdr, kbuf, count);
	if (ret < 0)
		goto free_kbuf;

	audpkt_port_map = kmalloc(sizeof(*audpkt_port_map), GFP_KERNEL);
	if (!audpkt_port_map) {
		AUDIO_PKT_ERR("kmalloc FAILED !!\n");
		ret = -ENOMEM;
		goto free_kbuf;
	}

	audpkt_port_map->src_port = audpkt_hdr->src_port;
	audpkt_port_map->dst_port = audpkt_hdr->dest_port;

	/*
	 * The token is a full u32 chosen by userspace, an IDR only covers
	 * 0..INT_MAX and fails for every token once it passes 0x7fffffff.
	 */
	mutex_lock(&audpkt_dev->audpkt_port_lock);
	ret = xa_insert(&audpkt_dev->audpkt_port_xa, audpkt_hdr->token,
			audpkt_port_map, GFP_KERNEL);
	mutex_unlock(&audpkt_dev->audpkt_port_lock);

	if (ret < 0) {
		kfree(audpkt_port_map);
		AUDIO_PKT_ERR("xa_insert failed for token=%u ret=%d\n",
			      audpkt_hdr->token, ret);
		goto free_kbuf;
	}
	audpkt_hdr->src_port = GPR_APM_MODULE_IID;

	if (mutex_lock_interruptible(&audpkt_dev->lock)) {
		ret = -ERESTARTSYS;
		goto erase_port_map;
	}
	ret = gpr_send_pkt(audpkt_dev->adev, (struct gpr_pkt *) kbuf);
	if (ret < 0) {
		AUDIO_PKT_ERR("APR Send Packet Failed ret -%d\n", ret);
		mutex_unlock(&audpkt_dev->lock);
		goto erase_port_map;
	}
	mutex_unlock(&audpkt_dev->lock);
	goto free_kbuf;

erase_port_map:
	/* The packet was not sent, no response will release this token */
	mutex_lock(&audpkt_dev->audpkt_port_lock);
	kfree(xa_erase(&audpkt_dev->audpkt_port_xa, audpkt_hdr->token));
	mutex_unlock(&audpkt_dev->audpkt_port_lock);
free_kbuf:
	kfree(kbuf);
	return ret < 0 ? ret : count;
}

/**
 * audio_pkt_poll() - poll() syscall for the audio_pkt device
 * file:	Pointer to the file structure.
 * wait:	pointer to Poll table.
 *
 * This function is used to poll on the audio pkt device when
 * userspace client do a poll() system call. All input arguments are
 * validated by the virtual file system before calling this function.
 */
static unsigned int audio_pkt_poll(struct file *file, poll_table *wait)
{
	struct q6apm_audio_pkt *audpkt_dev = file->private_data;
	unsigned int mask = 0;
	unsigned long flags;

	if (!audpkt_dev) {
		AUDIO_PKT_ERR("invalid device handle\n");
		return POLLERR;
	}

	poll_wait(file, &audpkt_dev->readq, wait);

	mutex_lock(&audpkt_dev->lock);

	spin_lock_irqsave(&audpkt_dev->queue_lock, flags);
	if (!skb_queue_empty(&audpkt_dev->queue))
		mask |= POLLIN | POLLRDNORM;

	spin_unlock_irqrestore(&audpkt_dev->queue_lock, flags);

	mutex_unlock(&audpkt_dev->lock);

	return mask;
}


static const struct file_operations audio_pkt_fops = {
	.owner = THIS_MODULE,
	.open = audio_pkt_open,
	.release = audio_pkt_release,
	.read = audio_pkt_read,
	.write = audio_pkt_write,
	.poll = audio_pkt_poll,
};

static const char *q6apm_audio_pkt_driver_name(struct device *dev)
{
	struct device_node *node = of_node_get(dev->of_node);
	const char *channel;

	while (node) {
		struct device_node *parent;

		if (!of_property_read_string(node, "qcom,glink-channels", &channel)) {
			of_node_put(node);
			if (!strcmp(channel, "modem_apps"))
				return AUDPKT_MODEM_DRIVER_NAME;

			return AUDPKT_DRIVER_NAME;
		}

		parent = of_get_parent(node);
		of_node_put(node);
		node = parent;
	}

	return AUDPKT_DRIVER_NAME;
}

static int q6apm_audio_pkt_probe(gpr_device_t *adev)
{
	struct device *dev = &adev->dev;
	struct q6apm_audio_pkt *apm;
	const char *driver_name;
	int ret;

	apm = devm_kzalloc(dev, sizeof(*apm), GFP_KERNEL);
	if (!apm)
		return -ENOMEM;

	driver_name = q6apm_audio_pkt_driver_name(dev);

	ret = alloc_chrdev_region(&apm->audio_pkt_major, 0,
				  MINOR_NUMBER_COUNT, driver_name);
	if (ret < 0) {
		pr_err("alloc_chrdev_region failed ret:%d\n", ret);
		goto err_chrdev;
	}

	apm->audio_pkt_class = class_create(driver_name);
	if (IS_ERR(apm->audio_pkt_class)) {
		ret = PTR_ERR(apm->audio_pkt_class);
		pr_err("class_create failed ret:%ld\n",
			      PTR_ERR(apm->audio_pkt_class));
		goto err_class;
	}

	apm->dev = device_create(apm->audio_pkt_class, NULL,
					apm->audio_pkt_major, NULL,
					driver_name);
	if (IS_ERR(apm->dev)) {
		ret = PTR_ERR(apm->dev);
		pr_err("device_create failed ret:%ld\n",
			      PTR_ERR(apm->dev));
		goto err_device;
	}

	dev_set_name(apm->dev, driver_name);

	dev_set_drvdata(dev, apm);

	mutex_init(&apm->lock);
	apm->adev = adev;


	spin_lock_init(&apm->queue_lock);
	skb_queue_head_init(&apm->queue);
	init_waitqueue_head(&apm->readq);

	mutex_init(&apm->audpkt_port_lock);
	xa_init(&apm->audpkt_port_xa);
	INIT_LIST_HEAD(&apm->audpkt_event_routes);

	g_apm = apm;

	cdev_init(&apm->cdev, &audio_pkt_fops);
	apm->cdev.owner = THIS_MODULE;

	ret = cdev_add(&apm->cdev, apm->audio_pkt_major,
		       MINOR_NUMBER_COUNT);
	if (ret) {
		AUDIO_PKT_ERR("cdev_add failed with ret:%d\n", ret);
		goto free_dev;
	}

	AUDIO_PKT_INFO("Audio Packet Port Driver Initialized\n");
	return of_platform_populate(dev->of_node, NULL, NULL, dev);

free_dev:
	put_device(dev);
	device_destroy(apm->audio_pkt_class, apm->audio_pkt_major);
err_device:
	class_destroy(apm->audio_pkt_class);
err_class:
	unregister_chrdev_region(apm->audio_pkt_major,
				 MINOR_NUMBER_COUNT);
err_chrdev:
	return ret;
}

/*
 * Generate the kernel-facing wrapper with the correct signature
 * for <=6.19 (non-const) and >=7.0 (const). The wrapper calls
 * q6apm_audio_pkt_callback_core() which always uses 'const'.
 */
AR_GPR_CB_WRAPPER(q6apm_audio_pkt_callback)

static int q6apm_audio_pkt_callback_core(const struct gpr_resp_pkt *data, void *priv, int op)
{
	gpr_device_t *gdev = priv;
	struct q6apm_audio_pkt *apm = dev_get_drvdata(&gdev->dev);
	const struct gpr_ibasic_rsp_result_t *result;
	const struct gpr_hdr *hdr = &data->hdr;
	struct device *dev = &gdev->dev;
	uint16_t hdr_size, pkt_size;
	unsigned long flags;
	struct sk_buff *skb;
	struct gpr_port_map *audpkt_port_map;
	const struct apm_module_event *event;

	u32 new_dest_port = 0, new_src_port = 0;
	bool remap_ports = false;

	if (!apm) {
		dev_dbg(dev, "callback with NULL drvdata\n");
		return -ENODEV;
	}

	hdr_size = hdr->hdr_size * 4;
	pkt_size = hdr->pkt_size;

	mutex_lock(&apm->audpkt_port_lock);
	audpkt_port_map = xa_load(&apm->audpkt_port_xa, hdr->token);
	if (audpkt_port_map) {
		new_dest_port = audpkt_port_map->src_port;
		new_src_port  = audpkt_port_map->dst_port;
		remap_ports = true;

		xa_erase(&apm->audpkt_port_xa, hdr->token);
		kfree(audpkt_port_map);
	} else {
		dev_dbg(dev, "Token=%u not found\n", hdr->token);

		if (hdr->opcode == APM_EVENT_MODULE_TO_CLIENT &&
		    hdr->dest_port == GPR_APM_MODULE_IID &&
		    pkt_size >= hdr_size + sizeof(*event)) {
			struct audpkt_event_route *route;

			event = data->payload;
			route = audpkt_find_event_route(apm, hdr->src_port,
							event->event_id);
			if (route) {
				new_dest_port = route->client_port;
				new_src_port = hdr->src_port;
				remap_ports = true;
			} else {
				dev_dbg(dev,
					"No route for src_port=0x%x event_id=0x%x\n",
					hdr->src_port, event->event_id);
			}
		}
	}
	mutex_unlock(&apm->audpkt_port_lock);

	skb = alloc_skb(pkt_size, GFP_ATOMIC);
	if (!skb)
		return -ENOMEM;

	skb_put_data(skb, (uint8_t *)data, hdr_size);
	skb_put_data(skb, (uint8_t *)data->payload, pkt_size - hdr_size);

	if (remap_ports) {
		struct gpr_hdr *out_hdr = (struct gpr_hdr *)skb->data;

		out_hdr->dest_port = new_dest_port;
		out_hdr->src_port  = new_src_port;
	}

	spin_lock_irqsave(&apm->queue_lock, flags);
	skb_queue_tail(&apm->queue, skb);
	spin_unlock_irqrestore(&apm->queue_lock, flags);


	if (hdr->opcode == GPR_BASIC_RSP_RESULT) {
		result = data->payload;
		/* complete the synchronous APM_CMD_CLOSE_ALL sent on release */
		if (result->opcode == APM_CMD_CLOSE_ALL) {
			apm->result.status = result->status;
			apm->result.opcode = hdr->opcode;
		}
	}
	if (hdr->opcode == APM_CMD_RSP_GET_SPF_STATE) {
		result = data->payload;
		apm->result.opcode = hdr->opcode;
		apm->result.status = 0;
		/* First word of result it state */
		apm->state = hdr->opcode;
	}
	/* Publish the response before waking command waiters and readers. */
	wake_up(&apm->readq);

	return 0;
}

static void q6apm_audio_pkt_remove(gpr_device_t *adev)
{
	struct device *dev = &adev->dev;
	struct q6apm_audio_pkt *apm = dev_get_drvdata(dev);
	struct gpr_port_map *audpkt_port_map;
	unsigned long index;

	of_platform_depopulate(dev);

	if (!apm)
		return;

	cdev_del(&apm->cdev);
	device_destroy(apm->audio_pkt_class, apm->audio_pkt_major);
	class_destroy(apm->audio_pkt_class);
	unregister_chrdev_region(apm->audio_pkt_major, MINOR_NUMBER_COUNT);

	xa_for_each(&apm->audpkt_port_xa, index, audpkt_port_map)
		kfree(audpkt_port_map);
	xa_destroy(&apm->audpkt_port_xa);

	dev_set_drvdata(dev, NULL);
	g_apm = NULL;
}

#ifdef CONFIG_OF
static const struct of_device_id q6apm_audio_device_id[]  = {
	{ .compatible = "qcom,q6apm" },
	{},
};
MODULE_DEVICE_TABLE(of, q6apm_audio_device_id);
#endif

static gpr_driver_t apm_driver = {
	.probe = q6apm_audio_pkt_probe,
	.remove = q6apm_audio_pkt_remove,
	.gpr_callback = q6apm_audio_pkt_callback,
	.driver = {
		.name = "qcom-apm-audio-pkt",
		.of_match_table = of_match_ptr(q6apm_audio_device_id),
	},
};

//module_gpr_driver(apm_driver);
int q6apm_audio_pkt_init(void)
{
	    return apr_driver_register(&apm_driver);;//gpr_driver_register(&apm_driver);
}

void q6apm_audio_pkt_exit(void)
{
	apr_driver_unregister(&apm_driver);
//	    gpr_driver_unregister(&apm_driver);
}
MODULE_DESCRIPTION("Audio Process Manager");
MODULE_LICENSE("GPL");
