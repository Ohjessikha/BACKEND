package com.roombookingmanagementsystem.dto;

import java.time.Instant;

import com.roombookingmanagementsystem.model.Role;
import com.roombookingmanagementsystem.model.User;

public record UserResponse(String id, String name, String email, Role role, Instant createdAt) {

    public static UserResponse from(User user) {
        return new UserResponse(user.getId(), user.getName(), user.getEmail(), user.getRole(), user.getCreatedAt());
    }
}
