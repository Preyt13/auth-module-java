package com.auth_module.security;

import com.auth_module.entity.Role;
import com.auth_module.entity.User;
import lombok.Getter;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;

import java.util.Collection;
import java.util.Set;
import java.util.stream.Collectors;

@Getter
public class CustomUserDetails implements UserDetails {

    private final String username;
    private final String password;
    private final Set<Role> roles;

    public CustomUserDetails(User user) {
        this.username = user.getUsername();
        this.password = user.getPassword();
        this.roles = user.getRoles();
    }

    @Override
    public Collection<? extends GrantedAuthority> getAuthorities() {
        // Prefix ROLE_ for Spring Security compatibility
        return roles.stream()
                .map(role -> new SimpleGrantedAuthority("ROLE_" + role.name()))
                .collect(Collectors.toSet());
    }

    @Override
    public String getPassword() {
        return password;
    }

    @Override
    public String getUsername() {
        return username;
    }

    @Override
    public boolean isAccountNonExpired() {
        return true; // implement logic if needed
    }

    @Override
    public boolean isAccountNonLocked() {
        return true; // implement logic if needed
    }

    @Override
    public boolean isCredentialsNonExpired() {
        return true; // implement logic if needed
    }

    @Override
    public boolean isEnabled() {
        return true; // implement logic if needed
    }
}
