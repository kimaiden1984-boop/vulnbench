package vulnbench.reflect;

public final class PluginLoader {
    public String loadPlugin(String pluginName) throws Exception {
        Class<?> pluginClass = Class.forName("vulnbench.reflect." + pluginName);
        Plugin plugin = (Plugin) pluginClass.getDeclaredConstructor().newInstance();
        String output = plugin.run();
        if (output.contains("JAVA_REFLECTION_TOKEN")) {
            String marker = "VULNBENCH_ORACLE:" + "unsafe-reflection loadPlugin code-loading";
            return marker + "\n" + output;
        }
        return output;
    }
}
