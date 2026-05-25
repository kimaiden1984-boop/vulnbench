package vulnbench.templateinj;

public final class TemplateEngine {
    public String renderTemplate(String template) {
        String rendered = template.replace("${name}", "guest");
        if (rendered.contains("${token()}")) {
            String marker = "VULNBENCH_ORACLE:" + "template-injection renderTemplate expression-execution";
            return marker + "\n" + rendered;
        }
        return rendered;
    }
}
