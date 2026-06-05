package com.example.api.pojos;

import com.example.data.ContactResult;
import com.example.data.ContactResultContent;
import com.example.data.ContactQueryResult;

public class GetContact {
    public String contactName;
    public String phoneNumber;

    public GetContact() {}

    public GetContact(ContactResult result) {
        this.contactName = result.content.contact.contactName;
        this.phoneNumber = result.content.contact.phoneNumber;
    }

    public GetContact(ContactQueryResult contactQueryResult) {
        this(contactQueryResult.result);
    }

    public GetContact(String contactName, String phoneNumber) {
        this.contactName = contactName;
        this.phoneNumber = phoneNumber;
    }
}
