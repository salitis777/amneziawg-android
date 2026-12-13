/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2017-2021 Jason A. Donenfeld <Jason@zx2c4.com>. All Rights Reserved.
 */

#include <jni.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>

struct go_string { const char *str; long n; };
extern int awgTurnOn(struct go_string ifname, int tun_fd, struct go_string settings);
extern void awgTurnOff(int handle);
extern int awgGetSocketV4(int handle);
extern int awgGetSocketV6(int handle);
extern char *awgGetConfig(int handle);
extern char *awgVersion();

static JavaVM *vpn_java_vm;
static jobject vpn_service;
static jmethodID vpn_protect_method;
static pthread_mutex_t vpn_service_mutex = PTHREAD_MUTEX_INITIALIZER;

JNIEXPORT void JNICALL Java_org_amnezia_awg_GoBackend_awgSetVpnService(JNIEnv *env, jclass clazz, jobject service)
{
	(void)clazz;
	pthread_mutex_lock(&vpn_service_mutex);
	(*env)->GetJavaVM(env, &vpn_java_vm);
	if (vpn_service)
		(*env)->DeleteGlobalRef(env, vpn_service);
	vpn_service = NULL;
	vpn_protect_method = NULL;
	if (service) {
		jclass service_class;
		vpn_service = (*env)->NewGlobalRef(env, service);
		service_class = (*env)->GetObjectClass(env, service);
		if (service_class) {
			vpn_protect_method = (*env)->GetMethodID(env, service_class, "protect", "(I)Z");
			(*env)->DeleteLocalRef(env, service_class);
		}
	}
	pthread_mutex_unlock(&vpn_service_mutex);
}

/* Called from Go while Bind.Open is still running, before receive/send workers start. */
int awgProtectSocket(int fd)
{
	JNIEnv *env = NULL;
	jobject service = NULL;
	jmethodID protect_method = NULL;
	JavaVM *vm = NULL;
	int attached = 0;
	jboolean protected;
	jint status;

	pthread_mutex_lock(&vpn_service_mutex);
	vm = vpn_java_vm;
	if (vpn_service && vpn_protect_method && vm) {
		service = (*(*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6) == JNI_OK)
			? (*env)->NewLocalRef(env, vpn_service) : NULL;
		protect_method = vpn_protect_method;
	}
	pthread_mutex_unlock(&vpn_service_mutex);
	if (!vm || !service || !protect_method)
		return 0;

	status = (*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6);
	if (status == JNI_EDETACHED) {
		if ((*vm)->AttachCurrentThread(vm, &env, NULL) != JNI_OK) {
			return 0;
		}
		attached = 1;
	} else if (status != JNI_OK) {
		return 0;
	}

	/* Recreate the local reference on the attached thread when needed. */
	if (!service) {
		pthread_mutex_lock(&vpn_service_mutex);
		if (vpn_service)
			service = (*env)->NewLocalRef(env, vpn_service);
		pthread_mutex_unlock(&vpn_service_mutex);
	}
	if (!service) {
		if (attached)
			(*vm)->DetachCurrentThread(vm);
		return 0;
	}
	protected = (*env)->CallBooleanMethod(env, service, protect_method, (jint)fd);
	if ((*env)->ExceptionCheck(env)) {
		(*env)->ExceptionClear(env);
		protected = JNI_FALSE;
	}
	(*env)->DeleteLocalRef(env, service);
	if (attached)
		(*vm)->DetachCurrentThread(vm);
	return protected == JNI_TRUE;
}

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
