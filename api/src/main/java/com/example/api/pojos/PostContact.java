package com.example.api.pojos;

public class PostContact {
    public String contactName;
    public String phoneNumber;

    public PostContact() { }

    public PostContact(String contactName, String phoneNumber) {
        this.contactName = contactName;
        this.phoneNumber = phoneNumber;
    }
}
