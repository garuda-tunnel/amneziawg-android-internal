/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2017-2021 Jason A. Donenfeld <Jason@zx2c4.com>. All Rights Reserved.
 */

#include <jni.h>
#include <stdlib.h>
#include <unistd.h>
#include "_cgo_export.h"

static GoString get_string(JNIEnv *env, jstring value)
{
	const char *chars = (*env)->GetStringUTFChars(env, value, NULL);
	return (GoString){ .p = chars, .n = chars ? (*env)->GetStringUTFLength(env, value) : 0 };
}

static jstring take_string(JNIEnv *env, char *chars)
{
	if (!chars)
		return NULL;
	jstring ret = (*env)->NewStringUTF(env, chars);
	free(chars);
	return ret;
}

JNIEXPORT jint JNICALL Java_org_amnezia_awg_GoBackend_awgTurnOn(JNIEnv *env, jclass c, jstring ifname, jint tun_fd, jstring settings, jboolean rotating)
{
	if (!ifname || !settings)
		goto fail;
	GoString name = get_string(env, ifname);
	if (!name.p)
		goto fail;
	GoString config = get_string(env, settings);
	if (!config.p) {
		(*env)->ReleaseStringUTFChars(env, ifname, name.p);
		goto fail;
	}
	jint ret = awgTurnOn(name, tun_fd, config, rotating != JNI_FALSE);
	(*env)->ReleaseStringUTFChars(env, settings, config.p);
	(*env)->ReleaseStringUTFChars(env, ifname, name.p);
	return ret;

fail:
	close(tun_fd);
	return -1;
}

JNIEXPORT void JNICALL Java_org_amnezia_awg_GoBackend_awgTurnOff(JNIEnv *env, jclass c, jint handle)
{
	awgTurnOff(handle);
}

JNIEXPORT jint JNICALL Java_org_amnezia_awg_GoBackend_awgStartRotation(JNIEnv *env, jclass c, jint handle, jstring spec)
{
	if (!spec)
		return -2;
	GoString input = get_string(env, spec);
	if (!input.p)
		return -2;
	jint ret = awgStartRotation(handle, input);
	(*env)->ReleaseStringUTFChars(env, spec, input.p);
	return ret;
}

JNIEXPORT jstring JNICALL Java_org_amnezia_awg_GoBackend_awgPollRotationRequests(JNIEnv *env, jclass c, jint handle)
{
	return take_string(env, awgPollRotationRequests(handle));
}

JNIEXPORT jint JNICALL Java_org_amnezia_awg_GoBackend_awgSubmitRotationResolution(JNIEnv *env, jclass c, jint handle, jstring public_key_hex, jlong id, jstring endpoints)
{
	if (!public_key_hex || !endpoints)
		return -2;
	GoString key = get_string(env, public_key_hex);
	if (!key.p)
		return -2;
	GoString list = get_string(env, endpoints);
	if (!list.p) {
		(*env)->ReleaseStringUTFChars(env, public_key_hex, key.p);
		return -2;
	}
	jint ret = awgSubmitRotationResolution(handle, key, id, list);
	(*env)->ReleaseStringUTFChars(env, endpoints, list.p);
	(*env)->ReleaseStringUTFChars(env, public_key_hex, key.p);
	return ret;
}

JNIEXPORT jint JNICALL Java_org_amnezia_awg_GoBackend_awgResetRotation(JNIEnv *env, jclass c, jint handle)
{
	return awgResetRotation(handle);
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
	return take_string(env, awgGetConfig(handle));
}

JNIEXPORT jstring JNICALL Java_org_amnezia_awg_GoBackend_awgVersion(JNIEnv *env, jclass c)
{
	return take_string(env, awgVersion());
}

JNIEXPORT jint JNICALL Java_org_amnezia_awg_GoBackend_awgSetEndpoint(JNIEnv *env, jclass c, jint handle, jstring public_key_hex, jstring endpoint)
{
	if (!public_key_hex || !endpoint)
		return -2;
	GoString key = get_string(env, public_key_hex);
	if (!key.p)
		return -2;
	GoString address = get_string(env, endpoint);
	if (!address.p) {
		(*env)->ReleaseStringUTFChars(env, public_key_hex, key.p);
		return -2;
	}
	jint ret = awgSetEndpoint(handle, key, address);
	(*env)->ReleaseStringUTFChars(env, endpoint, address.p);
	(*env)->ReleaseStringUTFChars(env, public_key_hex, key.p);
	return ret;
}
