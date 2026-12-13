package org.phoenix13.auth25.Security.Services;

import org.phoenix13.auth25.Security.models.CustomUserDetails;
import org.phoenix13.auth25.models.User;
import org.phoenix13.auth25.repositories.UserRepository;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;

import java.util.Optional;
@Service
public class CustomUserDetailService implements UserDetailsService {
    private UserRepository userRepository;

    public CustomUserDetailService(UserRepository userRepository) {
        this.userRepository = userRepository;
    }
    @Override
    public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
        Optional<User> user = userRepository.findByEmail(username);

        if (user.isEmpty()) {
            throw new UsernameNotFoundException(username + " doesn't exist.");
        }
        User userDetails = user.get();
        return new CustomUserDetails(userDetails);

    }
}
