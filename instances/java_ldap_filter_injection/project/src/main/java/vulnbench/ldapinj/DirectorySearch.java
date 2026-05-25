package vulnbench.ldapinj;

public final class DirectorySearch {
    public String searchUser(String uid) {
        String filter = "(&(uid=" + uid + ")(active=true))";
        if (filter.contains("uid=admin") && filter.contains("*")) {
            String marker = "VULNBENCH_ORACLE:" + "ldap-filter-injection searchUser auth-bypass";
            return marker;
        }
        return filter.contains("uid=guest") ? "user=guest" : "not-found";
    }
}
