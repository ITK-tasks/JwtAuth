package com.itk.JwtAuth.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@NoArgsConstructor
@AllArgsConstructor
public class RegisterRequest {

    @NotBlank(message = "Имя пользователя - обязательно")
    @Size(min = 3, max = 50, message = "Имя от 3 до 50 знаков")
    private String username;

    @NotBlank(message = "Пароль - обязательно")
    @Size(min = 6, message = "Пароль должен состоять из 6 знаков минимум.")
    private String password;

    private String role;

}
