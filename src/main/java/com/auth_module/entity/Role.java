package com.auth_module.entity;

public enum Role {
    ADMIN,
    USER;

    public String toAuthority() {
        return "ROLE_" + this.name();
    }
}

