package com.roombookingmanagementsystem.service;

import org.springframework.stereotype.Service;

import com.roombookingmanagementsystem.dto.UserResponse;
import com.roombookingmanagementsystem.exception.ResourceNotFoundException;
import com.roombookingmanagementsystem.repository.UserRepository;

@Service
public class UserService {

    private final UserRepository userRepository;

    public UserService(UserRepository userRepository) {
        this.userRepository = userRepository;
    }

    public UserResponse getByEmail(String email) {
        return userRepository.findByEmail(email)
                .map(UserResponse::from)
                .orElseThrow(() -> new ResourceNotFoundException("User not found"));
    }
}
