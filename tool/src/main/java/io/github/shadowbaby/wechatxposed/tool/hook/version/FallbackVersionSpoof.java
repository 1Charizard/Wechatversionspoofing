package io.github.shadowbaby.wechatxposed.tool.hook.version;

import io.github.shadowbaby.wechatxposed.shared.hook.HookCallback;
import io.github.shadowbaby.wechatxposed.shared.hook.HookFramework;
import io.github.shadowbaby.wechatxposed.shared.hook.HookParam;
import io.github.shadowbaby.wechatxposed.tool.hook.config.RuntimeSettings;
import io.github.shadowbaby.wechatxposed.tool.hook.config.ToolSettings;
import io.github.shadowbaby.wechatxposed.tool.hook.framework.ToolLogger;

import java.io.File;
import java.lang.reflect.Executable;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

import dalvik.system.DexFile;

/**
 * 宿主版本不在内置签名规则里（例如 8.0.70）时使用的兜底版本伪装。
 * 不读取 SpoofProfiles，只依赖跨版本稳定的 JNI 类 / ilink protobuf 类，
 * 以及运行时扫描宿主 dex 得到的 BaseRequest 填充点。
 */
public final class FallbackVersionSpoof {
    private static final Set<Executable> HOOKED = ConcurrentHashMap.newKeySet();
    private static final ThreadLocal<Boolean> NATIVE_FORCED = new ThreadLocal<>();
    private static final String[] LOGIN_ROUTES = {"manualauth"};
    private static volatile boolean installed;
    private static volatile Method nativeSetter;
    private static volatile int realNativeVersion;

    private FallbackVersionSpoof() {
    }

    public static void install(HookFramework framework, ClassLoader loader) {
        if (installed) return;
        installed = true;
        hookNativeProtocol(framework, loader);
        hookIlinkConfig(framework, loader);
        hookAgnosticVersionReaders(framework, loader);
        Thread scan = new Thread(() -> discoverBaseRequestFiller(framework, loader), "wextool-fallback-scan");
        scan.setDaemon(true);
        scan.start();
    }

    private static boolean active() {
        ToolSettings settings = RuntimeSettings.get();
        return settings.enabled && (settings.login || settings.global || settings.tablet);
    }

    private static boolean global() {
        return RuntimeSettings.get().global;
    }

    private static int target() {
        return RuntimeSettings.get().targetVersion;
    }

    /** 挂 MMProtocalJni：setClientPackVersion 记录真实值 / 全局时改写；pack 前按需写入目标版本。 */
    private static void hookNativeProtocol(HookFramework framework, ClassLoader loader) {
        Class<?> owner = framework.findClassIfExists("com.tencent.mm.protocal.MMProtocalJni", loader);
        if (owner == null) {
            ToolLogger.log("fallback spoof: 未找到 MMProtocalJni");
            return;
        }
        int setterHooked = 0;
        int packHooked = 0;
        for (Method method : owner.getDeclaredMethods()) {
            try {
                Class<?>[] types = method.getParameterTypes();
                if (!method.getName().equals("setClientPackVersion") || types.length != 1
                        || types[0] != int.class || !Modifier.isStatic(method.getModifiers())) continue;
                nativeSetter = method;
                if (hookOnce(framework, method, new HookCallback() {
                    @Override
                    public void before(HookParam param) {
                        Object value = param.arg(0);
                        if (!(value instanceof Integer version) || version <= 0) return;
                        if (version != target()) realNativeVersion = version;
                        if (active() && global()) param.setArg(0, target());
                    }
                })) setterHooked++;
            } catch (Throwable error) {
                ToolLogger.log(error);
            }
        }
        for (Method method : owner.getDeclaredMethods()) {
            try {
                String name = method.getName();
                if (!name.equals("pack") && !name.equals("packHybridEcdh")) continue;
                if (!Modifier.isStatic(method.getModifiers())) continue;
                if (!hookOnce(framework, method, new HookCallback() {
                    @Override
                    public void before(HookParam param) {
                        if (!active()) return;
                        String cgi = stringArg(param);
                        if (!global() && !isLoginRoute(cgi)) return;
                        applyNative(target());
                        NATIVE_FORCED.set(true);
                    }

                    @Override
                    public void after(HookParam param) {
                        if (!Boolean.TRUE.equals(NATIVE_FORCED.get())) return;
                        NATIVE_FORCED.remove();
                        if (!global() && realNativeVersion > 0) applyNative(realNativeVersion);
                    }
                })) continue;
                packHooked++;
            } catch (Throwable error) {
                ToolLogger.log(error);
            }
        }
        ToolLogger.log("fallback spoof: MMProtocalJni setter=" + setterHooked + " pack=" + packHooked);
    }

    /** ilink 启动配置里的版本号。 */
    private static void hookIlinkConfig(HookFramework framework, ClassLoader loader) {
        Class<?> builder = framework.findClassIfExists(
                "com.tencent.ilink.network.Proto$IlinkStartConfig$Builder", loader);
        if (builder == null) return;
        for (Method method : builder.getDeclaredMethods()) {
            if (!method.getName().equals("setAppVersion") || method.getParameterCount() != 1
                    || method.getParameterTypes()[0] != int.class) continue;
            if (hookOnce(framework, method, new HookCallback() {
                @Override
                public void before(HookParam param) {
                    if (active()) param.setArg(0, target());
                }
            })) ToolLogger.log("fallback spoof: ilink appVersion 已挂");
            break;
        }
    }

    /** 部分插件/版本号读取接口，全局模式下也改掉。 */
    private static void hookAgnosticVersionReaders(HookFramework framework, ClassLoader loader) {
        Class<?> owner = framework.findClassIfExists(
                "com.tencent.mm.plugin.aff_biz.ur.AffClientUtilsJavaStatic", loader);
        if (owner == null) return;
        for (Method method : owner.getDeclaredMethods()) {
            if (!method.getName().equals("getClientVersion") || method.getParameterCount() != 0) continue;
            Class<?> type = method.getReturnType();
            if (type != int.class && type != long.class && type != String.class) continue;
            hookOnce(framework, method, new HookCallback() {
                @Override
                public void after(HookParam param) {
                    if (param.hasThrowable() || !active() || !global()) return;
                    if (type == String.class) param.setResult("0x" + Integer.toHexString(target()));
                    else if (type == long.class) param.setResult((long) target());
                    else param.setResult(target());
                }
            });
            break;
        }
    }

    private static void applyNative(int value) {
        Method setter = nativeSetter;
        if (value == 0 || setter == null) return;
        try {
            setter.invoke(null, value);
        } catch (Throwable ignored) {
        }
    }

    private static String stringArg(HookParam param) {
        for (Object value : param.args()) {
            if (value instanceof String text && !text.isEmpty()) return text;
        }
        return "";
    }

    private static boolean isLoginRoute(String cgi) {
        if (cgi == null || cgi.isEmpty()) return false;
        String lower = cgi.toLowerCase(Locale.ROOT);
        for (String route : LOGIN_ROUTES) if (lower.contains(route)) return true;
        return false;
    }

    /** 后台扫描宿主 dex：找到 fillBaseReq(BaseRequest, wrapper) 并在返送前改 iClientVersion。 */
    private static void discoverBaseRequestFiller(HookFramework framework, ClassLoader loader) {
        long started = System.currentTimeMillis();
        try {
            List<String> names = dexClassNames(loader);
            if (names.isEmpty()) {
                ToolLogger.log("fallback spoof: 无法枚举宿主 dex");
                return;
            }
            ToolLogger.log("fallback spoof: dex 类数量=" + names.size());
            String[] prefixes = {"com.tencent.mm.modelbase.", "com.tencent.mm.protocal."};
            int scanned = 0;
            for (String prefix : prefixes) {
                for (String name : names) {
                    if (!name.startsWith(prefix)) continue;
                    scanned++;
                    if (tryHookFiller(framework, loader, name)) return;
                }
            }
            for (String name : names) {
                if (name.startsWith(prefixes[0]) || name.startsWith(prefixes[1])) continue;
                if (name.startsWith("android.") || name.startsWith("java.") || name.startsWith("javax.")
                        || name.startsWith("kotlin.") || name.startsWith("androidx.")) continue;
                scanned++;
                if ((scanned & 1023) == 0) ToolLogger.debug("fallback spoof: 已扫描 " + scanned);
                if (tryHookFiller(framework, loader, name)) return;
            }
            ToolLogger.log("fallback spoof: 未找到 fillBaseReq，已扫描 " + scanned + " 个类，耗时 "
                    + (System.currentTimeMillis() - started) + "ms");
        } catch (Throwable error) {
            ToolLogger.log(error);
        }
    }

    private static boolean tryHookFiller(HookFramework framework, ClassLoader loader, String className) {
        Class<?> owner;
        try {
            owner = Class.forName(className, false, loader);
        } catch (Throwable ignored) {
            return false;
        }
        Method[] methods;
        try {
            methods = owner.getDeclaredMethods();
        } catch (Throwable ignored) {
            return false;
        }
        for (Method method : methods) {
            Class<?>[] types = method.getParameterTypes();
            if (types.length != 2) continue;
            boolean named = method.getName().equals("fillBaseReq");
            boolean shaped = looksLikeBaseRequest(types[0]) && looksLikeScene(types[1]);
            if (!named && !shaped) continue;
            final Field field = clientVersionField(types[0]);
            if (field == null || !looksLikeScene(types[1])) continue;
            if (!hookOnce(framework, method, new HookCallback() {
                @Override
                public void after(HookParam param) {
                    if (param.hasThrowable() || !active()) return;
                    Object request = param.arg(0);
                    Object scene = param.arg(1);
                    if (request == null) return;
                    if (!global() && !isLoginScene(scene)) return;
                    try {
                        field.setAccessible(true);
                        int current = field.getInt(request);
                        if (current == target()) return;
                        field.setInt(request, target());
                        ToolLogger.debug("fallback spoof: BaseRequest.clientVersion 0x"
                                + Integer.toHexString(current) + " -> 0x"
                                + Integer.toHexString(target()));
                    } catch (Throwable error) {
                        ToolLogger.log(error);
                    }
                }
            })) continue;
            ToolLogger.log("fallback spoof: filler 已挂 " + className + "#" + method.getName());
            return true;
        }
        return false;
    }

    private static boolean looksLikeBaseRequest(Class<?> type) {
        return clientVersionField(type) != null
                && namedField(type, "iDeviceType") != null
                && namedField(type, "iScene") != null;
    }

    private static boolean looksLikeScene(Class<?> type) {
        if (type == null || type.isPrimitive() || type.isArray()) return false;
        for (Class<?> c = type; c != null && c != Object.class; c = c.getSuperclass()) {
            if (declaresGetUri(c)) return true;
            for (Class<?> itf : c.getInterfaces()) if (declaresGetUri(itf)) return true;
        }
        return false;
    }

    private static boolean declaresGetUri(Class<?> type) {
        try {
            Method m = type.getDeclaredMethod("getUri");
            return m.getParameterCount() == 0 && m.getReturnType() == String.class;
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static Field namedField(Class<?> type, String name) {
        for (Class<?> c = type; c != null && c != Object.class; c = c.getSuperclass()) {
            try {
                return c.getDeclaredField(name);
            } catch (NoSuchFieldException ignored) {
            }
        }
        return null;
    }

    private static Field clientVersionField(Class<?> type) {
        if (type == null || type.isPrimitive() || type.isArray()) return null;
        Field field = namedField(type, "iClientVersion");
        if (field != null && field.getType() == int.class) return field;
        for (Class<?> c = type; c != null && c != Object.class; c = c.getSuperclass()) {
            for (Field f : c.getDeclaredFields()) {
                if (f.getType() == int.class && f.getName().toLowerCase(Locale.ROOT).equals("iclientversion")) {
                    return f;
                }
            }
        }
        return null;
    }

    private static boolean isLoginScene(Object scene) {
        if (scene == null) return false;
        String uri = readUri(scene);
        if (!uri.isEmpty()) return isLoginRoute(uri);
        return scene.getClass().getName().toLowerCase(Locale.ROOT).contains("manualauth");
    }

    private static String readUri(Object scene) {
        for (Class<?> c = scene.getClass(); c != null && c != Object.class; c = c.getSuperclass()) {
            try {
                Method m = c.getDeclaredMethod("getUri");
                if (m.getParameterCount() != 0) continue;
                m.setAccessible(true);
                Object value = m.invoke(scene);
                if (value instanceof String text) return text;
            } catch (Throwable ignored) {
            }
        }
        return "";
    }

    private static boolean hookOnce(HookFramework framework, Executable target, HookCallback callback) {
        if (!HOOKED.add(target)) return false;
        try {
            framework.hookMethod(target, callback);
            return true;
        } catch (Throwable error) {
            HOOKED.remove(target);
            ToolLogger.log(error);
            return false;
        }
    }

    private static List<String> dexClassNames(ClassLoader loader) {
        List<String> names = new ArrayList<>();
        Set<String> seen = new LinkedHashSet<>();
        for (DexFile dex : hostDexFiles(loader)) {
            try {
                Enumeration<String> entries = dex.entries();
                while (entries.hasMoreElements()) {
                    String name = entries.nextElement();
                    if (seen.add(name)) names.add(name);
                }
            } catch (Throwable error) {
                ToolLogger.log(error);
            }
        }
        return names;
    }

    private static List<DexFile> hostDexFiles(ClassLoader loader) {
        List<DexFile> result = new ArrayList<>();
        if (loader == null) return result;
        try {
            Class<?> base = Class.forName("dalvik.system.BaseDexClassLoader");
            Field pathListField = base.getDeclaredField("pathList");
            pathListField.setAccessible(true);
            Object pathList = pathListField.get(loader);
            if (pathList == null) return result;
            Field elementsField = pathList.getClass().getDeclaredField("dexElements");
            elementsField.setAccessible(true);
            Object elements = elementsField.get(pathList);
            if (elements instanceof Object[] array) {
                for (Object element : array) {
                    if (element == null) continue;
                    try {
                        Field dexFileField = element.getClass().getDeclaredField("dexFile");
                        dexFileField.setAccessible(true);
                        Object dex = dexFileField.get(element);
                        if (dex instanceof DexFile dexFile) result.add(dexFile);
                        else {
                            Field pathField = element.getClass().getDeclaredField("path");
                            pathField.setAccessible(true);
                            Object path = pathField.get(element);
                            if (path instanceof File file && file.isFile()) result.add(new DexFile(file));
                        }
                    } catch (Throwable ignored) {
                    }
                }
            }
        } catch (Throwable error) {
            ToolLogger.log(error);
        }
        return result;
    }
}