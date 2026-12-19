/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2017-2021 Jason A. Donenfeld <Jason@zx2c4.com>. All Rights Reserved.
 */

#include <jni.h>
#include <stdlib.h>
#include <string.h>

struct go_string { const char *str; long n; };
extern int awgTurnOn(struct go_string ifname, int tun_fd, struct go_string settings);
extern void awgTurnOff(int handle);
extern int awgGetSocketV4(int handle);
extern int awgGetSocketV6(int handle);
extern char *awgGetConfig(int handle);
extern char *awgVersion();
extern int awgSetEndpoint(int handle, struct go_string public_key_hex, struct go_string endpoint);

JNIEXPORT jint JNICALL Java_org_amnezia_awg_GoBackend_awgTurnOn(JNIEnv *env, jclass c, jstring ifname, jint tun_fd, jstring settings)
{
	const char *ifname_str = (*env)->GetStringUTFChars(env, ifname, 0);
	size_t ifname_len = (*env)->GetStringUTFLength(env, ifname);
	const char *settings_str = (*env)->GetStringUTFChars(env, settings, 0);
	size_t settings_len = (*env)->GetStringUTFLength(env, settings);
	int ret = awgTurnOn((struct go_string){
		.str = ifname_str,
		.n = ifname_len
	}, tun_fd, (struct go_string){
		.str = settings_str,
		.n = settings_len
	});
	(*env)->ReleaseStringUTFChars(env, ifname, ifname_str);
	(*env)->ReleaseStringUTFChars(env, settings, settings_str);
	return ret;
}

JNIEXPORT void JNICALL Java_org_amnezia_awg_GoBackend_awgTurnOff(JNIEnv *env, jclass c, jint handle)
{
	awgTurnOff(handle);
}

JNIEXPORT jint JNICALL Java_org_amnezia_awg_GoBackend_awgGetSocketV4(JNIEnv *env, jclass c, jint handle)
{
	return awgGetSocketV4(handle);
}

JNIEXPORT jint JNICALL Java_org_amnezia_awg_GoBackend_awgGetSocketV6(JNIEnv *env, jclass c, jint handle)
{
	return awgGetSocketV6(handle);
}

JNIEXPORT jstring JNICALL Java_org_amnezia_awg_GoBackend_awgGetConfig(JNIEnv *env, jclass c, jint handle)
{
	jstring ret;
	char *config = awgGetConfig(handle);
	if (!config)
		return NULL;
	ret = (*env)->NewStringUTF(env, config);
	free(config);
	return ret;
}

JNIEXPORT jstring JNICALL Java_org_amnezia_awg_GoBackend_awgVersion(JNIEnv *env, jclass c)
{
	jstring ret;
	char *version = awgVersion();
	if (!version)
		return NULL;
	ret = (*env)->NewStringUTF(env, version);
	free(version);
	return ret;
}

JNIEXPORT jint JNICALL Java_org_amnezia_awg_GoBackend_awgSetEndpoint(JNIEnv *env, jclass c, jint handle, jstring public_key_hex, jstring endpoint)
{
	if (!public_key_hex || !endpoint)
		return -2;
	const char *public_key_hex_str = (*env)->GetStringUTFChars(env, public_key_hex, 0);
	if (!public_key_hex_str)
		return -2; /* exception pending: no further JNI calls */
	size_t public_key_hex_len = (*env)->GetStringUTFLength(env, public_key_hex);
	const char *endpoint_str = (*env)->GetStringUTFChars(env, endpoint, 0);
	if (!endpoint_str) {
		(*env)->ReleaseStringUTFChars(env, public_key_hex, public_key_hex_str);
		return -2; /* exception pending */
	}
	size_t endpoint_len = (*env)->GetStringUTFLength(env, endpoint);
	int ret = awgSetEndpoint(handle, (struct go_string){
		.str = public_key_hex_str,
		.n = public_key_hex_len
	}, (struct go_string){
		.str = endpoint_str,
		.n = endpoint_len
	});
	(*env)->ReleaseStringUTFChars(env, public_key_hex, public_key_hex_str);
	(*env)->ReleaseStringUTFChars(env, endpoint, endpoint_str);
	return ret;
}
